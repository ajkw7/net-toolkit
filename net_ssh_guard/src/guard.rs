use anyhow::Context;

use crate::{
    bpf, cidr,
    config::{Config, XdpConfig},
    firewall::{LiveRange, Nft},
    geoip::GeoIp,
    parser::{self, LoginEvent},
    watcher,
};

use ipnetwork::IpNetwork;
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

/// Loads the config at `config_path` and runs the watch-parse-ban loop until interrupted
/// (Ctrl+C); enforcement is skipped (logged only) when `dry_run` is set.
pub fn run(config_path: &str, dry_run: bool) -> anyhow::Result<()> {
    let cfg = Config::load(config_path)?;

    let allowlist = cfg.parsed_allowlist()?;
    if !allowlist.is_empty() {
        log::info!(
            "{} allowlist entr{} loaded; matching hosts are never banned",
            allowlist.len(),
            if allowlist.len() == 1 { "y" } else { "ies" }
        );
    }
    if dry_run {
        log::info!("--dry-run: bans/unbans will be logged but not applied");
    }

    let (mut state, geoip) = build_initial_state(&cfg, dry_run);
    state.enforcer.adopt_existing_bans(&allowlist);
    let running = install_ctrlc_handler()?;

    const MAX_LOG_READ_BYTES: u64 = 4 * 1024 * 1024;

    let log_file = cfg.log_file.clone();
    let callback_log_file = log_file.clone();
    let ban_duration = (cfg.ban_seconds > 0).then(|| Duration::from_secs(cfg.ban_seconds));

    // Seeded to the log's current length (tail, not replay) — starting at
    // 0 would trip the threshold for every past offender on startup.
    let mut read_offset: u64 = std::fs::metadata(&log_file).map(|m| m.len()).unwrap_or(0);
    // Seeded alongside `read_offset` so a rotation that happens before
    // the very first tick is still detected relative to the file that
    // was actually open at startup.
    let mut last_identity: Option<(u64, u64)> = std::fs::metadata(&log_file)
        .ok()
        .as_ref()
        .and_then(file_identity);

    // Reused across every callback tick instead of allocating fresh — this
    // fires on every log-write event, potentially many times per second
    // during the exact brute-force flood this tool exists to catch.
    let mut read_buf: Vec<u8> = Vec::new();
    let mut line_buf = String::new();
    let mut last_housekeeping: Option<Instant> = None;

    watcher::watch_file(&log_file, running, move || {
        on_watch_tick(WatchTick {
            state: &mut state,
            cfg: &cfg,
            allowlist: &allowlist,
            geoip: &geoip,
            log_file: &callback_log_file,
            max_log_read_bytes: MAX_LOG_READ_BYTES,
            read_offset: &mut read_offset,
            last_identity: &mut last_identity,
            read_buf: &mut read_buf,
            line_buf: &mut line_buf,
            ban_duration,
            dry_run,
            last_housekeeping: &mut last_housekeeping,
        });
    })
    .with_context(|| format!("watching {}", log_file))?;

    Ok(())
}

/// Builds the nftables/eBPF-backed [`BanEnforcer`] and empty tracking
/// state `run` starts from, plus the GeoIP database if one is configured.
fn build_initial_state(cfg: &Config, dry_run: bool) -> (BanState, Option<GeoIp>) {
    let nft = Nft::from_config(cfg);
    let geoip = load_geoip(&cfg.geoip_db);
    let ssh_bpf = if dry_run || cfg.interface.is_empty() {
        None
    } else {
        attach_and_configure_bpf(&cfg.interface, &cfg.xdp, cfg.ipv6_mask)
    };

    let state = BanState {
        attempts: HashMap::new(),
        subnet_attempts: HashMap::new(),
        publickey_failures: HashMap::new(),
        enforcer: BanEnforcer {
            nft,
            ssh_bpf,
            bans: HashMap::new(),
            failed_bans: HashMap::new(),
            last_reconcile: None,
            dry_run,
        },
        warned_attempts_cap: false,
    };
    (state, geoip)
}

/// Installs a Ctrl+C handler that clears the returned flag, the signal
/// `watcher::watch_file`'s loop watches to know when to stop.
fn install_ctrlc_handler() -> anyhow::Result<Arc<AtomicBool>> {
    let running = Arc::new(AtomicBool::new(true));
    let handler_flag = running.clone();
    match ctrlc::set_handler(move || {
        log::info!("shutdown signal received");
        handler_flag.store(false, Ordering::SeqCst);
    }) {
        Ok(()) | Err(ctrlc::Error::MultipleHandlers) => {}
        Err(err) => return Err(err).context("registering Ctrl+C handler"),
    }
    Ok(running)
}

/// Everything one [`watcher::watch_file`] tick needs — grouped so the
/// closure in [`run`] stays a single call instead of threading a dozen
/// captured locals through by hand.
struct WatchTick<'a> {
    state: &'a mut BanState,
    cfg: &'a Config,
    allowlist: &'a [IpNetwork],
    geoip: &'a Option<GeoIp>,
    log_file: &'a str,
    max_log_read_bytes: u64,
    read_offset: &'a mut u64,
    last_identity: &'a mut Option<(u64, u64)>,
    read_buf: &'a mut Vec<u8>,
    line_buf: &'a mut String,
    ban_duration: Option<Duration>,
    dry_run: bool,
    last_housekeeping: &'a mut Option<Instant>,
}

/// One watcher tick: sweeps expired state, runs XDP auto-ban (at most once
/// per second), then parses and reacts to any new log lines.
fn on_watch_tick(t: WatchTick) {
    let now = Instant::now();
    let policy = BanPolicy {
        window: Duration::from_secs(t.cfg.window_seconds),
        threshold: t.cfg.threshold,
        allowlist: t.allowlist,
        ipv4_mask: t.cfg.ipv4_mask,
        ipv6_mask: t.cfg.ipv6_mask,
        dry_run: t.dry_run,
        subnet_threshold: t.cfg.subnet_threshold,
        subnet_mask: t.cfg.subnet_mask,
        subnet_mask_v6: t.cfg.subnet_mask_v6,
    };

    let due_for_housekeeping = t
        .last_housekeeping
        .is_none_or(|prev| now.duration_since(prev) >= Duration::from_secs(1));
    if due_for_housekeeping {
        *t.last_housekeeping = Some(now);
        t.state.enforcer.sweep_expired(t.ban_duration);
        t.state.enforcer.sweep_stale_failed_bans();
        t.state.enforcer.reconcile_if_due(now);
        t.state
            .publickey_failures
            .retain(|_, seen_at| now.duration_since(*seen_at) < policy.window);
        sweep_stale_attempts(&mut t.state.attempts, now, t.cfg.window_seconds);
        sweep_stale_subnet_attempts(&mut t.state.subnet_attempts, now, t.cfg.window_seconds);

        if t.cfg.xdp.syn_threshold > 0 {
            let xdp_window = if t.cfg.xdp.window_seconds > 0 {
                t.cfg.xdp.window_seconds
            } else {
                10
            };
            apply_xdp_autoban(
                &mut t.state.enforcer,
                &policy,
                t.cfg.xdp.syn_threshold,
                xdp_window,
                t.geoip,
            );
        }
    }

    let got_new_lines = advance_log_read(
        t.log_file,
        t.max_log_read_bytes,
        t.read_offset,
        t.last_identity,
        t.read_buf,
        t.line_buf,
    );
    if !got_new_lines {
        return;
    }

    process_new_lines(t.line_buf, t.state, &policy, t.geoip);
}

/// `None` if `path` is empty or fails to load — never blocks startup.
fn load_geoip(path: &str) -> Option<GeoIp> {
    if path.is_empty() {
        return None;
    }
    match GeoIp::new(path) {
        Ok(geoip) => Some(geoip),
        Err(err) => {
            log::warn!("failed to load GeoIP database {path}: {err:#}");
            None
        }
    }
}

/// `None` on any failure — eBPF is a second, optional signal, so a
/// failed attach must not block the log-parsing + nftables path.
fn attach_and_configure_bpf(
    interface: &str,
    xdp: &XdpConfig,
    ipv6_mask: u8,
) -> Option<bpf::SshGuardBpf> {
    let mut ssh_bpf = match bpf::SshGuardBpf::load_and_attach(interface) {
        Ok(ssh_bpf) => ssh_bpf,
        Err(err) => {
            log::warn!(
                "eBPF/XDP enforcement unavailable ({err:#}); \
                 continuing with nftables-only blocking from log parsing"
            );
            return None;
        }
    };

    let settings = bpf::GuardSettings {
        ports: xdp.ports.clone(),
        window: Duration::from_secs(if xdp.window_seconds > 0 {
            xdp.window_seconds
        } else {
            10
        }),
    };
    if let Err(err) = ssh_bpf.apply_settings_with_ipv6_prefix(&settings, ipv6_mask) {
        log::warn!(
            "failed applying eBPF/XDP guard settings ({err:#}); SYN counters won't be tracked in-kernel"
        );
    } else if xdp.syn_threshold > 0 {
        log::info!(
            "SYN-flood auto-ban enabled via polled in-kernel counters (threshold={}, window={:?})",
            xdp.syn_threshold,
            settings.window
        );
    }

    Some(ssh_bpf)
}

/// A file's identity, stable across the file's own writes/truncation but
/// distinct from any other file even one recreated at the same path
/// (`logrotate`'s default `create` mode: rename the old file away, then
/// create a brand-new one at the same path with a new inode) — unlike
/// `copytruncate`-style rotation (truncate the *same* file in place),
/// `advance_log_read`'s own "did it shrink" check can't detect this on
/// its own, since the new file can easily already hold as many bytes as
/// `read_offset` by the time the next tick runs.
///
/// `(device_or_volume, inode_or_file_index)`; `None` when this platform's
/// filesystem doesn't report one (falls back to the shrink-only check).
#[cfg(unix)]
fn file_identity(meta: &std::fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    Some((meta.dev(), meta.ino()))
}

/// See the `#[cfg(unix)]` overload's doc comment. `file_index`/
/// `volume_serial_number` would give a true unique identity pair like
/// Unix's `(dev, ino)`, but both require the unstable `windows_by_handle`
/// std feature; `creation_time` (stable, 100ns-resolution FILETIME) is a
/// close enough proxy — a same-path file recreated by rotation gets a
/// fresh creation time essentially always.
#[cfg(windows)]
fn file_identity(meta: &std::fs::Metadata) -> Option<(u64, u64)> {
    use std::os::windows::fs::MetadataExt;
    Some((meta.creation_time(), 0))
}

/// See the `#[cfg(unix)]` overload's doc comment.
#[cfg(not(any(unix, windows)))]
fn file_identity(_meta: &std::fs::Metadata) -> Option<(u64, u64)> {
    None
}

/// Returns whether `line_buf` now has new lines worth processing —
/// `false` on an idle tick or a failed read (already logged).
fn advance_log_read(
    log_file: &str,
    max_bytes: u64,
    read_offset: &mut u64,
    last_identity: &mut Option<(u64, u64)>,
    read_buf: &mut Vec<u8>,
    line_buf: &mut String,
) -> bool {
    use std::io::{Seek, SeekFrom};

    // `watch_file` calls this every 1-second idle tick regardless of
    // activity, so a quiescent log would otherwise pay open+fstat+seek+
    // close forever. One stat covers the common no-change case; any other
    // outcome falls through to the full logic below, unchanged. Identity
    // isn't checked here — a same-tick rotation that also happens to
    // leave the new file exactly `*read_offset` bytes long has nothing
    // to read yet either way, and the slow path below catches the
    // rotation as soon as the new file actually grows.
    if let Ok(meta) = std::fs::metadata(log_file)
        && meta.len() == *read_offset
        && file_identity(&meta) == *last_identity
    {
        return false;
    }

    let mut file = match std::fs::File::open(log_file) {
        Ok(file) => file,
        Err(err) => {
            log::warn!("failed reading {log_file}: {err}");
            return false;
        }
    };

    let meta = match file.metadata() {
        Ok(meta) => meta,
        Err(err) => {
            log::warn!("failed statting {log_file}: {err}");
            return false;
        }
    };
    let len = meta.len();

    let identity = file_identity(&meta);
    let rotated = matches!((*last_identity, identity), (Some(prev), Some(curr)) if prev != curr);
    *last_identity = identity;

    if rotated || len < *read_offset {
        *read_offset = 0;
    }

    if len == *read_offset {
        return false; // nothing new since last read — common on an idle tick
    }

    if let Err(err) = file.seek(SeekFrom::Start(*read_offset)) {
        log::warn!("failed seeking {log_file}: {err}");
        return false;
    }

    let consumed = match read_new_lines(&mut file, max_bytes, read_buf, line_buf) {
        Ok(consumed) => consumed,
        Err(err) => {
            log::warn!("failed reading {log_file}: {err}");
            return false;
        }
    };
    *read_offset += consumed;

    true
}

/// Reads up to `max_bytes` from `file` (already seeked to the desired
/// start) into `scratch`, decodes whole lines into `contents`, and
/// returns the byte count to advance the read offset by.
///
/// Reads raw bytes, not `read_to_string`: an sshd username is
/// attacker-controlled and need not be valid UTF-8, and one bad byte
/// would fail the read outright — since the offset only advances by
/// what this returns, that failure would wedge the tailer, re-reading
/// the same bytes forever. Only whole lines are returned; a trailing
/// unflushed or `max_bytes`-truncated fragment is left for the next call
/// so it's re-read complete rather than silently skipped as a partial.
///
/// `scratch`/`contents` are caller-owned and reused, not allocated
/// fresh, since this runs on every watcher tick — potentially many times
/// per second during the exact log flood this tool exists to detect.
fn read_new_lines(
    file: &mut std::fs::File,
    max_bytes: u64,
    scratch: &mut Vec<u8>,
    contents: &mut String,
) -> std::io::Result<u64> {
    use std::io::Read;

    scratch.clear();
    file.take(max_bytes).read_to_end(scratch)?;

    let complete_len = match scratch.iter().rposition(|&b| b == b'\n') {
        Some(idx) => idx + 1,
        None if scratch.len() as u64 >= max_bytes => {
            // A single log line exceeded `max_bytes` without a newline; advance
            // past it so the tailer does not wedge re-reading the same prefix.
            log::warn!("skipping log line exceeding {max_bytes} bytes without a newline");
            let skipped = scratch.len() as u64;
            scratch.clear();
            contents.clear();
            return Ok(skipped);
        }
        None => 0,
    };
    scratch.truncate(complete_len);

    // Core promise of this fn: only whole lines go back, so the offset
    // always advances to a line boundary and no fragment reaches the
    // parser looking complete.
    debug_assert!(
        scratch.is_empty() || scratch.last() == Some(&b'\n'),
        "read_new_lines must only return whole, newline-terminated lines"
    );

    contents.clear();
    match std::str::from_utf8(scratch) {
        // Well-formed log: no extra copy beyond `push_str` itself.
        Ok(text) => contents.push_str(text),
        // Attacker-controlled bytes (e.g. a crafted username) can be
        // invalid UTF-8; fall back to lossy replacement only when needed.
        Err(_) => contents.push_str(&String::from_utf8_lossy(scratch)),
    }

    Ok(complete_len as u64)
}

fn log_ban(geoip: &Option<GeoIp>, ip: IpAddr, network: IpNetwork, dry_run: bool) {
    let prefix = if dry_run {
        "[DRY-RUN BLOCK]"
    } else {
        "[BLOCK]"
    };
    match geoip {
        Some(geoip) => {
            let country = geoip.country(ip);
            log::info!("{prefix} {network} ({country})");
        }
        None => log::info!("{prefix} {network}"),
    }
}

/// Wait before retrying `nft add` after a failure. Without this, a
/// stuck `nft` would get re-invoked synchronously on every subsequent
/// log line for the same offender, stalling the log-parsing thread.
const BAN_RETRY_COOLDOWN: Duration = Duration::from_secs(30);

/// A `failed_bans` entry older than this is evicted regardless of
/// whether `network` is ever retried again. Unlike `bans`, nothing else
/// prunes a failed-ban record for a network that's never seen again —
/// if `nft` is persistently failing (wrong table, missing privileges,
/// netlink lock contention, ...) while the host is exposed to ordinary
/// internet background-radiation scanning, every distinct, never-
/// repeating offending IP that fails to ban would otherwise leave a
/// permanent entry, growing this map without bound for as long as the
/// process runs. A generous multiple of [`BAN_RETRY_COOLDOWN`] so this
/// doesn't discard a failure still being actively retried.
const FAILED_BAN_RETENTION: Duration = Duration::from_secs(300);

/// How often in-memory bans are compared with the live nftables set.
const RECONCILE_INTERVAL: Duration = Duration::from_secs(30);

/// `in_bpf` records whether `ban` was to make an eBPF entry too, so sweep
/// doesn't re-derive that from the prefix and unban one that was
/// never made (e.g. a `/32` subnet_mask escalation ban).
struct BanEntry {
    banned_at: Instant,
    in_bpf: bool,
}

/// Owns the nftables/eBPF handles and the set of currently-banned networks.
struct BanEnforcer {
    nft: Nft,
    ssh_bpf: Option<bpf::SshGuardBpf>,
    // Unbounded except by `ssh.timeout` expiry — mirrors nftables' own
    // persistent ruleset, which this struct stays in sync with.
    bans: HashMap<IpNetwork, BanEntry>,
    // Networks whose most recent `nft add` failed, and when — consulted by
    // `ban` to skip retrying within `BAN_RETRY_COOLDOWN`.
    failed_bans: HashMap<IpNetwork, Instant>,
    last_reconcile: Option<Instant>,
    dry_run: bool,
}

impl BanEnforcer {
    /// Whether `ip` falls under any network already banned.
    fn covers(&self, ip: IpAddr) -> bool {
        self.bans.keys().any(|banned| banned.contains(ip))
    }

    /// Bans `network` unless already banned. Returns whether a new ban was
    /// issued. Dry-run updates `bans` bookkeeping without touching nftables.
    fn ban(&mut self, network: IpNetwork, in_bpf: bool) -> bool {
        if self.bans.contains_key(&network) {
            return false;
        }

        if !self.dry_run {
            if let Some(&last_failure) = self.failed_bans.get(&network)
                && Instant::now().duration_since(last_failure) < BAN_RETRY_COOLDOWN
            {
                return false;
            }

            if let Err(err) = self.nft.add(&network.to_string()) {
                log::error!("failed blocking {network}: {err:#}");
                self.failed_bans.insert(network, Instant::now());
                return false;
            }

            self.failed_bans.remove(&network);

            if in_bpf
                && let Some(bpf) = self.ssh_bpf.as_mut()
                && let Err(err) = bpf.ban_network(&network)
            {
                log::warn!("nft-blocked {network} but eBPF ban failed: {err:#}");
            }
        }

        self.bans.insert(
            network,
            BanEntry {
                banned_at: Instant::now(),
                in_bpf,
            },
        );
        true
    }

    /// Lifts any ban past `ban_duration`. No-op when `ban_duration` is `None`.
    fn sweep_expired(&mut self, ban_duration: Option<Duration>) {
        let Some(ban_duration) = ban_duration else {
            return;
        };

        let now = Instant::now();
        let expired: Vec<IpNetwork> = self
            .bans
            .iter()
            .filter(|&(_, entry)| now.duration_since(entry.banned_at) >= ban_duration)
            .map(|(&network, _)| network)
            .collect();

        for network in expired {
            if !self.dry_run {
                if let Err(err) = self.nft.remove(&network.to_string()) {
                    log::error!("failed unblocking {network}: {err:#}");
                    continue; // leave it tracked so we retry on the next sweep
                }

                if self.bans.get(&network).is_some_and(|entry| entry.in_bpf)
                    && let Some(bpf) = self.ssh_bpf.as_mut()
                    && let Err(err) = bpf.unban_network(&network)
                {
                    log::warn!("nft-unblocked {network} but eBPF unban failed: {err:#}");
                }
            }

            self.bans.remove(&network);
            let prefix = if self.dry_run {
                "[DRY-RUN UNBLOCK]"
            } else {
                "[UNBLOCK]"
            };
            log::info!("{prefix} {network}");
        }
    }

    /// Takes over the bans an earlier run left in nftables, so that they are
    /// lifted when their time is up. If a set can't be read, its bans stay
    /// there untracked, as before.
    fn adopt_existing_bans(&mut self, allowlist: &[IpNetwork]) {
        if self.dry_run {
            return;
        }
        for ipv6 in [false, true] {
            if ipv6 && self.nft.set_v6.is_none() {
                continue;
            }
            match self.nft.list(ipv6) {
                Ok(live) => self.adopt(&live, allowlist, Instant::now()),
                Err(err) => log::warn!("cannot take over earlier bans: {err:#}"),
            }
        }
    }

    fn adopt(&mut self, live: &[LiveRange], allowlist: &[IpNetwork], now: Instant) {
        for range in live {
            // Without a timeout there is no telling how old it is.
            let banned_at = range.age().and_then(|age| now.checked_sub(age));
            for network in range.networks() {
                if allowlist.iter().any(|net| cidr::overlaps(net, &network)) {
                    log::warn!("{network} is still banned but overlaps the allowlist");
                }
                self.bans.entry(network).or_insert(BanEntry {
                    banned_at: banned_at.unwrap_or(now),
                    in_bpf: false,
                });
            }
            log::info!("taking over the ban of {range} from an earlier run");
        }
    }

    /// Every [`RECONCILE_INTERVAL`], forgets bans that are no longer in the
    /// live nftables set. If the set can't be read, nothing changes.
    fn reconcile_if_due(&mut self, now: Instant) {
        if self.dry_run
            || self
                .last_reconcile
                .is_some_and(|last| now.duration_since(last) < RECONCILE_INTERVAL)
        {
            return;
        }
        self.last_reconcile = Some(now);
        for ipv6 in [false, true] {
            if !self.bans.keys().any(|network| network.is_ipv6() == ipv6) {
                continue;
            }
            match self.nft.list(ipv6) {
                Ok(live) => self.drop_missing_bans(ipv6, &live),
                Err(err) => log::warn!("cannot compare bans with nftables: {err:#}"),
            }
        }
    }

    /// Forgets every ban of one address family that `live` doesn't cover: a
    /// firewall reload, an administrator or the set's own timeout removed
    /// it. While still listed in `bans` it would keep the host from ever
    /// being banned again.
    fn drop_missing_bans(&mut self, ipv6: bool, live: &[LiveRange]) {
        let missing: Vec<IpNetwork> = self
            .bans
            .keys()
            .copied()
            .filter(|network| {
                network.is_ipv6() == ipv6 && !live.iter().any(|range| range.covers(network))
            })
            .collect();
        for network in missing {
            let in_bpf = self.bans.remove(&network).is_some_and(|entry| entry.in_bpf);
            if in_bpf
                && let Some(bpf) = self.ssh_bpf.as_mut()
                && let Err(err) = bpf.unban_network(&network)
            {
                log::warn!("{network} is gone from nftables but eBPF unban failed: {err:#}");
            }
            log::info!("{network} is no longer in the nftables set; not counting it as banned");
        }
    }

    /// Evicts `failed_bans` entries older than [`FAILED_BAN_RETENTION`] —
    /// see that constant's doc comment for why this is needed at all.
    /// Independent of [`Self::sweep_expired`]'s own `ban_duration`
    /// config: runs every tick regardless of whether successful bans are
    /// ever configured to expire.
    fn sweep_stale_failed_bans(&mut self) {
        let now = Instant::now();
        self.failed_bans
            .retain(|_, &mut failed_at| now.duration_since(failed_at) < FAILED_BAN_RETENTION);
    }
}

/// Static per-run ban policy, derived once from `Config` — grouped so
/// `process_new_lines`/`apply_subnet_escalation`/`apply_xdp_autoban`
/// take one reference instead of each threading every field through
/// its own parameter.
struct BanPolicy<'a> {
    window: Duration,
    threshold: usize,
    allowlist: &'a [IpNetwork],
    ipv4_mask: u8,
    ipv6_mask: u8,
    dry_run: bool,
    subnet_threshold: usize,
    subnet_mask: u8,
    subnet_mask_v6: u8,
}

/// Mutable ban-tracking state carried across every watcher tick.
struct BanState {
    // Bounded by eviction, not by cap: an entry (and each `Instant` in its
    // list) survives only while at least one attempt is within
    // `window_seconds` — `sweep_stale_attempts` retires the rest every
    // tick, so size tracks live offenders in the trailing window, not
    // total attempts ever seen. Keyed by `attempt_key`.
    attempts: HashMap<IpAddr, Vec<Instant>>,
    // Same eviction policy as `attempts`, per subnet — see
    // `sweep_stale_subnet_attempts`.
    subnet_attempts: HashMap<IpNetwork, HashMap<IpAddr, Instant>>,
    // Connections (address and port) whose first rejected public key was
    // counted, and when; swept with the same window.
    publickey_failures: HashMap<(IpAddr, u16), Instant>,
    enforcer: BanEnforcer,
    // Latches so the capacity warning logs once per saturation episode.
    warned_attempts_cap: bool,
}

/// Most distinct source IPs tracked in [`BanState::attempts`] at once.
const MAX_TRACKED_ATTEMPT_IPS: usize = 100_000;

fn process_new_lines(
    line_buf: &str,
    state: &mut BanState,
    policy: &BanPolicy,
    geoip: &Option<GeoIp>,
) {
    for line in line_buf.lines() {
        match parser::parse_event(line) {
            Some(LoginEvent::Failed(login)) => {
                let mut count = login.count;
                if login.publickey {
                    // An agent offers all its keys on one connection. That is
                    // one attempt, however many of them are rejected.
                    if !is_first_publickey_failure(state, policy, (login.ip, login.port)) {
                        continue;
                    }
                    count = 1;
                }
                for _ in 0..count.min(policy.threshold) {
                    process_login_attempt(state, policy, geoip, login.ip);
                    if state.enforcer.covers(login.ip) {
                        break;
                    }
                }
            }
            Some(LoginEvent::Accepted(ip)) => forget_attempts(state, policy, ip),
            None => {}
        }
    }
}

fn is_first_publickey_failure(
    state: &mut BanState,
    policy: &BanPolicy,
    connection: (IpAddr, u16),
) -> bool {
    let now = Instant::now();
    let seen = &mut state.publickey_failures;
    if seen
        .get(&connection)
        .is_some_and(|at| now.duration_since(*at) < policy.window)
    {
        return false;
    }
    // Past the cap every rejected key counts again.
    if seen.len() < MAX_TRACKED_ATTEMPT_IPS {
        seen.insert(connection, now);
    }
    true
}

/// Clears what was counted against a source that has now logged in.
fn forget_attempts(state: &mut BanState, policy: &BanPolicy, ip: IpAddr) {
    let key = attempt_key(policy, ip);
    state.attempts.remove(&key);
    for offenders in state.subnet_attempts.values_mut() {
        offenders.remove(&key);
    }
}

/// The address attempts from `ip` are counted under: `ip` itself, or for
/// IPv6 the base of its `ipv6_mask` network, whose addresses one host can
/// use at will.
fn attempt_key(policy: &BanPolicy, ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(_) => cidr::subnet(ip, policy.ipv6_mask).map_or(ip, |net| net.network()),
    }
}

/// Records one failed-login attempt, then bans `ip` (or escalates to a
/// subnet ban) once `policy.threshold` is exceeded within `policy.window`.
fn process_login_attempt(
    state: &mut BanState,
    policy: &BanPolicy,
    geoip: &Option<GeoIp>,
    ip: IpAddr,
) {
    if policy.allowlist.iter().any(|net| net.contains(ip)) {
        return; // must not count against others in the same IPv6 network
    }
    let now = Instant::now();
    let key = attempt_key(policy, ip);
    // Bound memory against a flood of distinct source addresses (trivial
    // with IPv6): past the cap, untracked newcomers are skipped (and
    // logged once) rather than growing the map without limit. Existing
    // offenders keep being counted, so ongoing brute force is still banned.
    if state.attempts.len() >= MAX_TRACKED_ATTEMPT_IPS && !state.attempts.contains_key(&key) {
        if !state.warned_attempts_cap {
            state.warned_attempts_cap = true;
            log::warn!(
                "tracking {MAX_TRACKED_ATTEMPT_IPS} distinct offending IPs; \
                 ignoring new ones until entries age out of the window"
            );
        }
        return;
    }
    if state.attempts.len() < MAX_TRACKED_ATTEMPT_IPS {
        state.warned_attempts_cap = false;
    }
    let list = state.attempts.entry(key).or_default();
    list.retain(|timestamp| now.duration_since(*timestamp) < policy.window);
    if list.len() < policy.threshold {
        list.push(now);
    }
    if list.len() < policy.threshold {
        return;
    }

    let Some((network, in_bpf)) = resolve_ban_target(policy, ip) else {
        list.clear();
        return;
    };

    // Already covered by a wider ban (e.g. subnet escalation).
    if state.enforcer.covers(ip) {
        list.clear();
        return;
    }

    if state.enforcer.ban(network, in_bpf) {
        list.clear();
        log_ban(geoip, ip, network, policy.dry_run);
    }

    if policy.subnet_threshold > 0 {
        let subnet_mask = match ip {
            IpAddr::V4(_) => policy.subnet_mask,
            IpAddr::V6(_) => policy.subnet_mask_v6,
        };
        apply_subnet_escalation(state, policy, key, subnet_mask, now);
    }
}

/// Resolves the network to ban for `ip` under `policy` (and whether the
/// eBPF program can match it), or `None` if banning should be
/// skipped because it's covered by an allowlist — directly, or because
/// the derived network would swallow one.
fn resolve_ban_target(policy: &BanPolicy, ip: IpAddr) -> Option<(IpNetwork, bool)> {
    if policy.allowlist.iter().any(|net| net.contains(ip)) {
        log::debug!("{ip} exceeded threshold but is allowlisted; not banning");
        return None;
    }

    let mask = match ip {
        IpAddr::V4(_) => policy.ipv4_mask,
        IpAddr::V6(_) => policy.ipv6_mask,
    };

    let Ok(mut network) = cidr::subnet(ip, mask) else {
        return None;
    };
    // An allowlisted neighbour must not shield the rest of its /64.
    if ip.is_ipv6()
        && policy
            .allowlist
            .iter()
            .any(|net| cidr::overlaps(net, &network))
    {
        network = ip.into();
    }

    // A wide enough ipv4_mask/ipv6_mask can ban allowlisted
    // hosts that never themselves offended.
    if policy
        .allowlist
        .iter()
        .any(|net| cidr::overlaps(net, &network))
    {
        log::warn!(
            "{ip} exceeded threshold but banning {network} would cover an \
             allowlisted network; skipping"
        );
        return None;
    }

    Some((network, fits_bpf(&network)))
}

/// Whether the eBPF program can match the ban of a host in `network`: it
/// looks up single addresses, and IPv6 also by `ipv6_mask`, which is all
/// that is ever banned for one IPv6 host.
fn fits_bpf(network: &IpNetwork) -> bool {
    network.is_ipv6() || network.prefix() == 32
}

/// Bans `ip`'s `subnet_mask`-sized network once `subnet_threshold` distinct
/// offenders are seen within it. Each offender's timestamp ages out
/// individually (`sweep_stale_subnet_attempts`), so the count reflects
/// distinct offenders in the trailing window, not an idle timer a single
/// repeat offender could keep alive forever.
fn apply_subnet_escalation(
    state: &mut BanState,
    policy: &BanPolicy,
    ip: IpAddr,
    subnet_mask: u8,
    now: Instant,
) {
    let Ok(subnet) = cidr::subnet(ip, subnet_mask) else {
        return;
    };

    if state.enforcer.bans.contains_key(&subnet) {
        return; // whole subnet already banned; nothing more to track
    }

    if state.subnet_attempts.len() >= MAX_TRACKED_ATTEMPT_IPS
        && !state.subnet_attempts.contains_key(&subnet)
    {
        return;
    }

    let offenders = state.subnet_attempts.entry(subnet).or_default();
    offenders.insert(ip, now);

    if offenders.len() >= policy.subnet_threshold {
        // A subnet-wide ban would also cover any allowlisted host inside
        // it, even one that never itself offended.
        if policy
            .allowlist
            .iter()
            .any(|net| cidr::overlaps(net, &subnet))
        {
            log::warn!(
                "subnet {subnet} reached escalation threshold but overlaps an \
                 allowlisted network; skipping subnet-wide ban (individual \
                 offenders may still be banned on their own)"
            );
            state.subnet_attempts.remove(&subnet);
            return;
        }

        // Remove narrower active bans strictly contained within `subnet` first
        // so nftables interval sets don't reject on overlap and earlier
        // host expiries don't punch holes in the wider subnet ban.
        let contained: Vec<IpNetwork> = state
            .enforcer
            .bans
            .keys()
            .copied()
            .filter(|&net| net.prefix() > subnet.prefix() && cidr::overlaps(&net, &subnet))
            .collect();
        for narrower in contained {
            if !state.enforcer.dry_run
                && let Err(err) = state.enforcer.nft.remove(&narrower.to_string())
            {
                log::warn!("failed removing superseded ban {narrower} before {subnet}: {err:#}");
            }
            if !state.enforcer.dry_run
                && state.enforcer.bans.get(&narrower).is_some_and(|e| e.in_bpf)
                && let Some(bpf) = state.enforcer.ssh_bpf.as_mut()
            {
                let _ = bpf.unban_network(&narrower);
            }
            state.enforcer.bans.remove(&narrower);
        }

        // Only clear on a successful ban — an `nft` failure must not
        // silently reset escalation progress back to zero.
        if state.enforcer.ban(subnet, false) {
            let prefix = if state.enforcer.dry_run {
                "[DRY-RUN BLOCK]"
            } else {
                "[BLOCK]"
            };
            log::info!("{prefix} {subnet} (subnet escalation)");
            state.subnet_attempts.remove(&subnet);
        }
    }
}

/// Bans any source whose in-kernel SYN counter (`ip_map`, via
/// `poll_sources`) reached `threshold`, through the same nft/eBPF
/// ban-and-expire path as log-based detections (`BanEnforcer::ban` /
/// `sweep_expired`). Keeping the ban *decision* in Rust means a
/// kernel-observed SYN flood and a log-observed auth failure share one
/// ban/unban codepath, instead of the kernel needing its own bookkeeping.
fn apply_xdp_autoban(
    enforcer: &mut BanEnforcer,
    policy: &BanPolicy,
    threshold: u64,
    window_seconds: u64,
    geoip: &Option<GeoIp>,
) {
    let Some(bpf) = enforcer.ssh_bpf.as_ref() else {
        return;
    };

    let attempts = match bpf.poll_sources() {
        Ok(attempts) => attempts,
        Err(err) => {
            log::warn!("failed polling eBPF SYN counters: {err:#}");
            return;
        }
    };

    let now_boot = monotonic_boot_duration();
    let window = Duration::from_secs(window_seconds);

    for info in attempts {
        if let Some(now) = now_boot
            && info.last_seen <= now
            && now.saturating_sub(info.last_seen) > window
        {
            continue;
        }
        if info.count >= threshold {
            apply_xdp_autoban_one(enforcer, policy, geoip, info);
        }
    }
}

#[cfg(target_os = "linux")]
fn monotonic_boot_duration() -> Option<Duration> {
    let ts = nix::time::clock_gettime(nix::time::ClockId::CLOCK_MONOTONIC).ok()?;
    let secs = u64::try_from(ts.tv_sec()).ok()?;
    let nanos = u32::try_from(ts.tv_nsec()).ok()?;
    Some(Duration::new(secs, nanos))
}

#[cfg(not(target_os = "linux"))]
fn monotonic_boot_duration() -> Option<Duration> {
    None
}

/// Bans one eBPF-reported SYN-flood source, unless it's allowlisted or
/// already covered by an existing ban. See [`apply_xdp_autoban`].
fn apply_xdp_autoban_one(
    enforcer: &mut BanEnforcer,
    policy: &BanPolicy,
    geoip: &Option<GeoIp>,
    info: bpf::SourceAttempts,
) {
    let ip = info.source.ip();

    if policy.allowlist.iter().any(|net| net.contains(ip)) {
        return;
    }

    // IPv6 is already counted by `ipv6_mask`.
    let network = match info.source {
        IpNetwork::V4(_) => match cidr::subnet(ip, policy.ipv4_mask) {
            Ok(network) => network,
            Err(_) => return,
        },
        IpNetwork::V6(_) => info.source,
    };

    // A wide enough network can hold allowlisted hosts that never
    // themselves offended. Which IPv6 address of it did is not known here.
    if policy
        .allowlist
        .iter()
        .any(|net| cidr::overlaps(net, &network))
    {
        log::warn!(
            "{ip} exceeded the in-kernel SYN threshold but banning {network} would cover \
             an allowlisted network; skipping"
        );
        return;
    }

    if enforcer.covers(ip) {
        if !enforcer.dry_run
            && let Some(bpf) = enforcer.ssh_bpf.as_mut()
        {
            let _ = bpf.reset_attempts(&info.source);
        }
        return; // already banned, by itself or in a wider ban
    }

    if enforcer.ban(network, fits_bpf(&network)) {
        log_ban(geoip, ip, network, policy.dry_run);
        if !enforcer.dry_run
            && let Some(bpf) = enforcer.ssh_bpf.as_mut()
            && let Err(err) = bpf.reset_attempts(&info.source)
        {
            log::warn!(
                "failed clearing ip_map counter for {}: {err:#}",
                info.source
            );
        }
    }
}

/// Drops per-IP attempt lists that have aged fully out of the window.
fn sweep_stale_attempts(
    attempts: &mut HashMap<IpAddr, Vec<Instant>>,
    now: Instant,
    window_seconds: u64,
) {
    let window = Duration::from_secs(window_seconds);
    attempts.retain(|_, list| {
        list.retain(|timestamp| now.duration_since(*timestamp) < window);
        !list.is_empty()
    });
}

/// Same as [`sweep_stale_attempts`], for subnet-escalation tracking: ages
/// out individual offenders, not just whole subnets.
fn sweep_stale_subnet_attempts(
    subnet_attempts: &mut HashMap<IpNetwork, HashMap<IpAddr, Instant>>,
    now: Instant,
    window_seconds: u64,
) {
    let window = Duration::from_secs(window_seconds);
    subnet_attempts.retain(|_, offenders| {
        offenders.retain(|_, seen_at| now.duration_since(*seen_at) < window);
        !offenders.is_empty()
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek, SeekFrom, Write};
    use std::net::Ipv4Addr;

    fn temp_file_with(contents: &[u8]) -> std::fs::File {
        let mut file = tempfile::tempfile().expect("create temp file");
        file.write_all(contents).expect("write temp file");
        file.seek(SeekFrom::Start(0)).expect("seek temp file");
        file
    }

    fn temp_log_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("net_ssh_guard_test_{name}_{}", std::process::id()))
    }

    #[test]
    fn advance_log_read_resets_the_offset_when_the_log_file_is_recreated_with_a_new_identity() {
        let path = temp_log_path("rotate_create_mode");
        let rotated_away = temp_log_path("rotate_create_mode_old");
        std::fs::remove_file(&path).ok();
        std::fs::remove_file(&rotated_away).ok();
        std::fs::write(&path, b"old line one\nold line two\n").unwrap();

        let mut read_offset = std::fs::metadata(&path).unwrap().len();
        let mut last_identity = file_identity(&std::fs::metadata(&path).unwrap());
        let mut read_buf = Vec::new();
        let mut line_buf = String::new();

        // Simulate `logrotate`'s default `create` mode: the old file is
        // renamed away, and a brand-new file (new inode/file-index) is
        // created at the same path — deliberately made to already exceed
        // the pre-rotation offset, the exact condition a shrink-only
        // check can't catch.
        std::fs::rename(&path, &rotated_away).unwrap();
        let mut new_content = Vec::new();
        while new_content.len() <= read_offset as usize {
            new_content.extend_from_slice(b"fresh attacker burst line\n");
        }
        std::fs::write(&path, &new_content).unwrap();

        let got_new_lines = advance_log_read(
            path.to_str().unwrap(),
            4 * 1024 * 1024,
            &mut read_offset,
            &mut last_identity,
            &mut read_buf,
            &mut line_buf,
        );

        std::fs::remove_file(&path).ok();
        std::fs::remove_file(&rotated_away).ok();

        assert!(
            got_new_lines,
            "the new file's content must not be silently skipped"
        );
        assert!(
            line_buf.contains("fresh attacker burst line"),
            "expected the post-rotation content, got: {line_buf:?}"
        );
        assert!(
            !line_buf.contains("old line"),
            "must not re-deliver the old (rotated-away) file's content"
        );
    }

    #[test]
    fn read_new_lines_tolerates_invalid_utf8_and_still_advances_the_offset() {
        let line = b"Failed password for invalid user \xff\xfe from 1.2.3.4 port 22 ssh2\n";
        let mut file = temp_file_with(line);
        let mut scratch = Vec::new();
        let mut contents = String::new();

        let consumed = read_new_lines(&mut file, 4096, &mut scratch, &mut contents)
            .expect("invalid UTF-8 must not error out");

        assert_eq!(
            consumed,
            line.len() as u64,
            "offset must advance past the malformed line, or the next read \
             would hit the same bytes and fail forever"
        );
        assert!(contents.contains("1.2.3.4"));
    }

    #[test]
    fn read_new_lines_holds_back_a_trailing_partial_line() {
        let mut file = temp_file_with(b"complete line\npartial line without newline");
        let mut scratch = Vec::new();
        let mut contents = String::new();

        let consumed = read_new_lines(&mut file, 4096, &mut scratch, &mut contents).unwrap();

        assert_eq!(consumed, "complete line\n".len() as u64);
        assert_eq!(contents, "complete line\n");
    }

    #[test]
    fn read_new_lines_caps_the_read_at_max_bytes() {
        let mut file = temp_file_with(b"aaaa\nbbbb\ncccc\n");
        let mut scratch = Vec::new();
        let mut contents = String::new();

        let consumed = read_new_lines(&mut file, 6, &mut scratch, &mut contents).unwrap();

        assert_eq!(consumed, "aaaa\n".len() as u64);
        assert_eq!(contents, "aaaa\n");
    }

    #[test]
    fn read_new_lines_reuses_buffers_across_calls_without_leaking_stale_data() {
        // A second, shorter call must not leave trailing content from the
        // first call's longer buffer.
        let mut file = temp_file_with(b"first line\n");
        let mut scratch = Vec::new();
        let mut contents = String::new();

        read_new_lines(&mut file, 4096, &mut scratch, &mut contents).unwrap();
        assert_eq!(contents, "first line\n");

        let mut file2 = temp_file_with(b"ab\n");
        let consumed = read_new_lines(&mut file2, 4096, &mut scratch, &mut contents).unwrap();

        assert_eq!(consumed, "ab\n".len() as u64);
        assert_eq!(
            contents, "ab\n",
            "stale data from the previous call leaked through"
        );
    }

    fn dry_run_enforcer() -> BanEnforcer {
        BanEnforcer {
            nft: Nft {
                family: "inet".to_string(),
                table: "filter".to_string(),
                set: "test".to_string(),
                set_v6: Some("test_v6".to_string()),
            },
            ssh_bpf: None,
            bans: HashMap::new(),
            failed_bans: HashMap::new(),
            last_reconcile: None,
            dry_run: true,
        }
    }

    fn dry_run_state() -> BanState {
        BanState {
            attempts: HashMap::new(),
            subnet_attempts: HashMap::new(),
            publickey_failures: HashMap::new(),
            enforcer: dry_run_enforcer(),
            warned_attempts_cap: false,
        }
    }

    #[test]
    fn sweep_stale_failed_bans_evicts_only_what_has_actually_expired() {
        let mut enforcer = dry_run_enforcer();
        let now = Instant::now();
        let long_ago = now
            .checked_sub(FAILED_BAN_RETENTION + Duration::from_secs(1))
            .expect("test host has been up longer than FAILED_BAN_RETENTION");

        let fresh: IpNetwork = "203.0.113.1/32".parse().unwrap();
        let stale: IpNetwork = "203.0.113.2/32".parse().unwrap();
        enforcer.failed_bans.insert(fresh, now);
        enforcer.failed_bans.insert(stale, long_ago);

        enforcer.sweep_stale_failed_bans();

        assert!(
            enforcer.failed_bans.contains_key(&fresh),
            "a still-recent failure must not be evicted"
        );
        assert!(
            !enforcer.failed_bans.contains_key(&stale),
            "a failure with no successful retry in FAILED_BAN_RETENTION must be evicted, \
             or a persistently-failing nft would grow this map without bound"
        );
    }

    /// A `BanPolicy` for tests that only care about `allowlist` and
    /// `subnet_threshold` — the other fields are unused by
    /// `apply_subnet_escalation`, so their values don't matter here.
    fn test_policy(allowlist: &[IpNetwork], subnet_threshold: usize) -> BanPolicy<'_> {
        BanPolicy {
            window: Duration::from_secs(300),
            threshold: 5,
            allowlist,
            ipv4_mask: 32,
            ipv6_mask: 64,
            dry_run: true,
            subnet_threshold,
            subnet_mask: 24,
            subnet_mask_v6: 64,
        }
    }

    fn banned_after(policy: &BanPolicy, lines: &[String]) -> Vec<String> {
        let mut state = dry_run_state();
        process_new_lines(&lines.join("\n"), &mut state, policy, &None);
        let mut banned: Vec<String> = state.enforcer.bans.keys().map(|n| n.to_string()).collect();
        banned.sort();
        banned
    }

    #[test]
    fn sources_the_kernel_counted_are_banned_as_configured() {
        let allowlist = ["2001:db8:a::7/128".parse().unwrap()];
        let policy = test_policy(&allowlist, 0);
        let mut enforcer = dry_run_enforcer();
        for source in ["203.0.113.5/32", "2001:db8:b::/64", "2001:db8:a::/64"] {
            let info = bpf::SourceAttempts {
                source: source.parse().unwrap(),
                count: 100,
                last_seen: Duration::ZERO,
            };
            apply_xdp_autoban_one(&mut enforcer, &policy, &None, info);
        }
        let banned = |net: &str| {
            let entry = enforcer.bans.get(&net.parse::<IpNetwork>().unwrap());
            entry.is_some_and(|entry| entry.in_bpf)
        };
        assert!(banned("203.0.113.5/32"));
        assert!(banned("2001:db8:b::/64"));
        assert_eq!(enforcer.bans.len(), 2, "the allowlisted /64 is left alone");
    }

    #[test]
    fn ipv6_bans_from_the_log_also_go_to_the_kernel_program() {
        let allowlist = ["2001:db8:a::7/128".parse().unwrap()];
        let mut policy = test_policy(&allowlist, 0);
        let mut target = |ip: &str, ipv4_mask| {
            policy.ipv4_mask = ipv4_mask;
            let (network, in_bpf) = resolve_ban_target(&policy, ip.parse().unwrap()).unwrap();
            (network.to_string(), in_bpf)
        };
        assert_eq!(
            target("2001:db8:b::5", 32),
            ("2001:db8:b::/64".into(), true)
        );
        assert_eq!(
            target("2001:db8:a::5", 32),
            ("2001:db8:a::5/128".into(), true)
        );
        assert_eq!(target("203.0.113.5", 32), ("203.0.113.5/32".into(), true));
        assert_eq!(target("203.0.113.5", 28), ("203.0.113.0/28".into(), false));
    }

    fn failed(method: &str, ip: &str, port: u16) -> String {
        format!("Dec 13 00:10:00 h sshd[1]: Failed {method} for root from {ip} port {port} ssh2")
    }

    #[test]
    fn repeated_message_lines_count_every_attempt() {
        let policy = test_policy(&[], 0);
        let repeated = |n: u32| {
            format!(
                "Dec 13 00:10:00 h sshd[1]: message repeated {n} times: \
                 [ Failed password for root from 203.0.113.5 port 22 ssh2]"
            )
        };
        let first = failed("password", "203.0.113.5", 22);
        assert!(banned_after(&policy, &[first.clone(), repeated(3)]).is_empty());
        assert_eq!(
            banned_after(&policy, &[first, repeated(4)]),
            ["203.0.113.5/32"]
        );
        assert_eq!(
            banned_after(&policy, &[repeated(4_000_000_000)]),
            ["203.0.113.5/32"]
        );
    }

    #[test]
    fn a_successful_login_resets_the_count() {
        let policy = test_policy(&[], 0);
        let four = vec![failed("password", "203.0.113.5", 22); 4];
        let accepted = |ip: &str| {
            format!("Dec 13 00:10:00 h sshd[1]: Accepted password for bob from {ip} port 9 ssh2")
        };
        let with = |line: String| [four.clone(), vec![line], four.clone()].concat();
        assert!(banned_after(&policy, &with(accepted("203.0.113.5"))).is_empty());
        assert_eq!(
            banned_after(&policy, &with(accepted("203.0.113.6"))),
            ["203.0.113.5/32"]
        );
    }

    #[test]
    fn many_offered_keys_are_one_attempt_but_many_connections_are_not() {
        let policy = test_policy(&[], 0);
        let agent = vec![failed("publickey", "203.0.113.5", 4000); 20];
        assert!(banned_after(&policy, &agent).is_empty());

        // The passwords tried on that connection still count one by one.
        let passwords = vec![failed("password", "203.0.113.5", 4000); 4];
        assert_eq!(
            banned_after(&policy, &[agent, passwords].concat()),
            ["203.0.113.5/32"]
        );

        let reconnecting: Vec<String> = (4000..4005)
            .map(|port| failed("publickey", "203.0.113.5", port))
            .collect();
        assert_eq!(banned_after(&policy, &reconnecting), ["203.0.113.5/32"]);
    }

    #[test]
    fn ipv6_is_counted_and_banned_by_64() {
        let policy = test_policy(&[], 0);
        let rotating: Vec<String> = (1..=5)
            .map(|host| failed("password", &format!("2001:db8:1:2::{host}"), 22))
            .collect();
        assert_eq!(banned_after(&policy, &rotating), ["2001:db8:1:2::/64"]);

        let different: Vec<String> = (1..=5)
            .map(|net| failed("password", &format!("2001:db8:1:{net}::1"), 22))
            .collect();
        assert!(banned_after(&policy, &different).is_empty());
    }

    #[test]
    fn an_allowlisted_ipv6_host_is_spared_without_shielding_its_network() {
        let allowlist = vec!["2001:db8:1:2::aa/128".parse::<IpNetwork>().unwrap()];
        let policy = test_policy(&allowlist, 0);
        let friend = vec![failed("password", "2001:db8:1:2::aa", 22); 9];
        let stranger = vec![failed("password", "2001:db8:1:2::bb", 22); 4];
        assert!(banned_after(&policy, &[friend, stranger.clone()].concat()).is_empty());
        assert_eq!(
            banned_after(&policy, &[stranger.clone(), stranger].concat()),
            ["2001:db8:1:2::bb/128"]
        );
    }

    #[test]
    fn earlier_bans_are_adopted_with_their_age() {
        let listing = r#"{"nftables": [{"metainfo": {}}, {"set": {"timeout": 3600, "elem": [
            {"elem": {"val": "192.0.2.1", "expires": 100}},
            {"elem": {"val": {"range": ["203.0.113.5", "203.0.113.6"]}, "expires": 3000}},
            "198.51.100.7"
        ]}}]}"#;
        let live = crate::firewall::parse_set(listing).unwrap();
        let mut enforcer = dry_run_enforcer();
        // Ahead, as an `Instant` from before the last boot may not exist.
        let now = Instant::now() + Duration::from_secs(3600);
        enforcer.adopt(&live, &[], now);

        let ages: HashMap<String, u64> = enforcer
            .bans
            .iter()
            .map(|(net, ban)| (net.to_string(), (now - ban.banned_at).as_secs()))
            .collect();
        let expected = [
            ("192.0.2.1/32", 3500),
            ("203.0.113.5/32", 600),
            ("203.0.113.6/32", 600),
            ("198.51.100.7/32", 0),
        ];
        assert_eq!(ages, expected.map(|(n, age)| (n.to_string(), age)).into());

        // They are known to be in the set, like any other ban.
        enforcer.drop_missing_bans(false, &live);
        assert_eq!(enforcer.bans.len(), 4);
        assert!(!enforcer.ban("192.0.2.1/32".parse().unwrap(), false));
    }

    #[test]
    fn a_ban_missing_from_the_live_set_can_be_made_again() {
        let mut state = dry_run_state();
        let policy = test_policy(&[], 0);
        for net in ["203.0.113.5/32", "198.51.100.7/32", "2001:db8:1:2::/64"] {
            assert!(state.enforcer.ban(net.parse().unwrap(), false));
        }
        let five = vec![failed("password", "203.0.113.5", 22); 5].join("\n");

        // After a firewall reload only 198.51.100.7 is still in the set.
        let live = [crate::firewall::LiveRange::host(
            "198.51.100.7".parse().unwrap(),
        )];
        state.enforcer.drop_missing_bans(false, &live);
        assert!(!state.enforcer.covers("203.0.113.5".parse().unwrap()));
        assert!(state.enforcer.covers("198.51.100.7".parse().unwrap()));
        assert!(
            state.enforcer.covers("2001:db8:1:2::1".parse().unwrap()),
            "the IPv6 set was not listed"
        );

        process_new_lines(&five, &mut state, &policy, &None);
        assert!(state.enforcer.covers("203.0.113.5".parse().unwrap()));
    }

    #[test]
    fn subnet_escalation_groups_distinct_hosts_in_the_same_subnet() {
        let mut state = dry_run_state();
        let policy = test_policy(&[], 2);

        apply_subnet_escalation(
            &mut state,
            &policy,
            "203.0.113.5".parse().unwrap(),
            24,
            Instant::now(),
        );
        assert!(state.enforcer.bans.is_empty());

        apply_subnet_escalation(
            &mut state,
            &policy,
            "203.0.113.9".parse().unwrap(),
            24,
            Instant::now(),
        );
        assert_eq!(state.enforcer.bans.len(), 1);
        assert!(
            state
                .enforcer
                .bans
                .contains_key(&"203.0.113.0/24".parse().unwrap())
        );
    }

    #[test]
    fn subnet_escalation_skips_the_ban_when_it_overlaps_the_allowlist() {
        let mut state = dry_run_state();
        let allowlist = vec!["203.0.113.200/32".parse::<IpNetwork>().unwrap()];
        let policy = test_policy(&allowlist, 2);

        for ip in ["203.0.113.5", "203.0.113.9"] {
            apply_subnet_escalation(&mut state, &policy, ip.parse().unwrap(), 24, Instant::now());
        }

        assert!(
            state.enforcer.bans.is_empty(),
            "subnet ban should have been skipped: it overlaps an allowlisted host"
        );
    }

    #[test]
    fn subnet_escalation_still_bans_when_allowlist_is_disjoint() {
        let mut state = dry_run_state();
        let allowlist = vec!["198.51.100.0/24".parse::<IpNetwork>().unwrap()];
        let policy = test_policy(&allowlist, 2);

        for ip in ["203.0.113.5", "203.0.113.9"] {
            apply_subnet_escalation(&mut state, &policy, ip.parse().unwrap(), 24, Instant::now());
        }

        assert_eq!(state.enforcer.bans.len(), 1);
    }

    #[test]
    fn attempts_cap_ignores_newcomers_while_still_banning_tracked_offenders() {
        let mut state = dry_run_state();
        let now = Instant::now();
        for i in 0..MAX_TRACKED_ATTEMPT_IPS {
            let ip = IpAddr::V4(Ipv4Addr::from(i as u32));
            state.attempts.insert(ip, vec![now]);
        }
        let mut policy = test_policy(&[], 0);
        policy.threshold = 2;

        // A newcomer past the cap is not inserted.
        let newcomer: IpAddr = "203.0.113.99".parse().unwrap();
        process_login_attempt(&mut state, &policy, &None, newcomer);
        assert!(!state.attempts.contains_key(&newcomer));
        assert!(state.warned_attempts_cap);

        // An already-tracked offender still increments and gets banned.
        let existing = IpAddr::V4(Ipv4Addr::from(1u32));
        process_login_attempt(&mut state, &policy, &None, existing);
        assert!(state.enforcer.covers(existing));
    }

    #[test]
    fn read_new_lines_advances_past_oversized_line_without_newline() {
        use std::io::Seek;

        let mut file = tempfile::tempfile().unwrap();
        std::io::Write::write_all(&mut file, &[b'A'; 64]).unwrap();
        file.seek(std::io::SeekFrom::Start(0)).unwrap();

        let mut scratch = Vec::new();
        let mut contents = String::new();
        let advance = read_new_lines(&mut file, 32, &mut scratch, &mut contents).unwrap();
        assert_eq!(advance, 32);
        assert!(contents.is_empty());
    }

    #[test]
    fn subnet_attempts_respects_cap() {
        let mut state = dry_run_state();
        let now = Instant::now();
        for i in 0..MAX_TRACKED_ATTEMPT_IPS {
            let net = IpNetwork::V4(
                ipnetwork::Ipv4Network::new(Ipv4Addr::from((i as u32) << 8), 24).unwrap(),
            );
            state.subnet_attempts.insert(net, HashMap::new());
        }
        let policy = test_policy(&[], 2);
        let extra: IpAddr = "203.0.113.5".parse().unwrap();
        apply_subnet_escalation(&mut state, &policy, extra, 24, now);
        assert_eq!(state.subnet_attempts.len(), MAX_TRACKED_ATTEMPT_IPS);
    }

    #[test]
    fn subnet_escalation_evicts_contained_host_bans_and_sweep_expired_removes_old_bans() {
        let mut state = dry_run_state();
        let policy = test_policy(&[], 2);
        let host1: IpNetwork = "203.0.113.5/32".parse().unwrap();
        assert!(state.enforcer.ban(host1, false));
        apply_subnet_escalation(
            &mut state,
            &policy,
            "203.0.113.5".parse().unwrap(),
            24,
            Instant::now(),
        );
        apply_subnet_escalation(
            &mut state,
            &policy,
            "203.0.113.9".parse().unwrap(),
            24,
            Instant::now(),
        );
        let subnet: IpNetwork = "203.0.113.0/24".parse().unwrap();
        assert!(!state.enforcer.bans.contains_key(&host1));
        assert!(state.enforcer.bans.contains_key(&subnet));

        // Force expiry and verify sweep_expired removes it.
        if let Some(entry) = state.enforcer.bans.get_mut(&subnet) {
            entry.banned_at = Instant::now() - Duration::from_secs(60);
        }
        state.enforcer.sweep_expired(Some(Duration::from_secs(30)));
        assert!(state.enforcer.bans.is_empty());
    }

    #[test]
    fn advance_log_read_detects_rotation_even_when_file_size_matches_offset() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("auth.log");
        std::fs::write(&log_path, "line1\n").unwrap();

        let mut offset = 0u64;
        let mut ident = None;
        let mut buf = Vec::new();
        let mut lines = String::new();
        assert!(advance_log_read(
            log_path.to_str().unwrap(),
            4096,
            &mut offset,
            &mut ident,
            &mut buf,
            &mut lines,
        ));
        assert_eq!(lines, "line1\n");

        // Replace with a different file of the exact same length.
        let rotated = dir.path().join("auth.log.1");
        std::fs::rename(&log_path, &rotated).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(&log_path, "line2\n").unwrap();
        if ident
            == std::fs::metadata(&log_path)
                .ok()
                .as_ref()
                .and_then(file_identity)
        {
            // NTFS tunneling can preserve creation_time on same-name recreate within 15s;
            // simulate distinct prior inode/creation identity to verify the fast-path guard.
            ident = Some((0, 0));
        }
        assert!(advance_log_read(
            log_path.to_str().unwrap(),
            4096,
            &mut offset,
            &mut ident,
            &mut buf,
            &mut lines,
        ));
        assert_eq!(lines, "line2\n");
    }
}
