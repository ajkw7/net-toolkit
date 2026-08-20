use anyhow::Context;

use crate::{
    bpf, cidr,
    config::{Config, XdpConfig},
    firewall::Nft,
    geoip::GeoIp,
    parser, watcher,
};

use ipnetwork::IpNetwork;
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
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

    let nft = Nft {
        family: cfg.nft_family.clone(),
        table: cfg.nft_table.clone(),
        set: cfg.nft_set.clone(),
    };

    let geoip = load_geoip(&cfg.geoip_db);

    let ssh_bpf = attach_and_configure_bpf(&cfg.interface, &cfg.xdp);

    let mut state = BanState {
        attempts: HashMap::new(),
        subnet_attempts: HashMap::new(),
        enforcer: BanEnforcer {
            nft,
            ssh_bpf,
            bans: HashMap::new(),
            failed_bans: HashMap::new(),
            dry_run,
        },
    };

    let running = Arc::new(AtomicBool::new(true));
    {
        let running = running.clone();
        ctrlc::set_handler(move || {
            log::info!("shutdown signal received");
            running.store(false, Ordering::SeqCst);
        })
        .context("registering Ctrl+C handler")?;
    }

    const MAX_LOG_READ_BYTES: u64 = 4 * 1024 * 1024;

    let log_file = cfg.log_file.clone();
    let callback_log_file = log_file.clone();

    let window_seconds = cfg.window_seconds;
    let threshold = cfg.threshold;
    let ipv4_mask = cfg.ipv4_mask;
    let ipv6_mask = cfg.ipv6_mask;
    let subnet_threshold = cfg.subnet_threshold;
    let subnet_mask = cfg.subnet_mask;
    let subnet_mask_v6 = cfg.subnet_mask_v6;
    let ban_duration = (cfg.ban_seconds > 0).then(|| Duration::from_secs(cfg.ban_seconds));
    let xdp_syn_threshold = cfg.xdp.syn_threshold;

    // Seeded to the log's current length (tail, not replay) — starting
    // at 0 would stamp the whole retained log history with one instant
    // and trip the threshold for every past offender on startup.
    let mut read_offset: u64 = std::fs::metadata(&log_file).map(|m| m.len()).unwrap_or(0);

    // Scratch buffers for `read_new_lines`, reused across every tick of the
    // callback below instead of each call allocating fresh — this callback
    // fires on every log-write notify event, potentially many times per
    // second during the exact brute-force flood this tool exists to catch.
    let mut read_buf: Vec<u8> = Vec::new();
    let mut line_buf = String::new();

    watcher::watch_file(&log_file, running, move || {
        let now = Instant::now();
        state.enforcer.sweep_expired(ban_duration);
        sweep_stale_attempts(&mut state.attempts, now, window_seconds);
        sweep_stale_subnet_attempts(&mut state.subnet_attempts, now, window_seconds);

        let policy = BanPolicy {
            window: Duration::from_secs(window_seconds),
            threshold,
            allowlist: &allowlist,
            ipv4_mask,
            ipv6_mask,
            dry_run,
            subnet_threshold,
            subnet_mask,
            subnet_mask_v6,
        };

        if xdp_syn_threshold > 0 {
            apply_xdp_autoban(&mut state.enforcer, &policy, xdp_syn_threshold, &geoip);
        }

        let got_new_lines = advance_log_read(
            &callback_log_file,
            MAX_LOG_READ_BYTES,
            &mut read_offset,
            &mut read_buf,
            &mut line_buf,
        );
        if !got_new_lines {
            return;
        }

        process_new_lines(&line_buf, &mut state, &policy, &geoip);
    })
    .with_context(|| format!("watching {}", log_file))?;

    Ok(())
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

/// `None` on any failure — eBPF is a second, optional signal; a failed
/// attach must not stop the log-parsing + nftables path from starting.
fn attach_and_configure_bpf(interface: &str, xdp: &XdpConfig) -> Option<bpf::SshGuardBpf<'static>> {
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
    if let Err(err) = ssh_bpf.apply_settings(&settings) {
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

/// Returns whether `line_buf` now has new lines worth processing —
/// `false` on an idle tick or a failed read (already logged).
fn advance_log_read(
    log_file: &str,
    max_bytes: u64,
    read_offset: &mut u64,
    read_buf: &mut Vec<u8>,
    line_buf: &mut String,
) -> bool {
    use std::io::{Seek, SeekFrom};

    // `watch_file` invokes this on every 1-second idle tick regardless of
    // file activity, so a quiescent auth log would otherwise still pay
    // open+fstat+seek+close every second forever. A path stat is one
    // syscall and, on the common no-change tick, is all this needs — any
    // other outcome (grown, shrunk/rotated, or the stat itself failing)
    // falls through to the exact logic below, unchanged.
    if let Ok(meta) = std::fs::metadata(log_file)
        && meta.len() == *read_offset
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

    let len = match file.metadata() {
        Ok(meta) => meta.len(),
        Err(err) => {
            log::warn!("failed statting {log_file}: {err}");
            return false;
        }
    };

    if len < *read_offset {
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
/// start) into `scratch`, decodes the whole lines found into `contents`,
/// and returns the number of bytes to advance the read offset by. Reads
/// raw bytes rather than `read_to_string`: an sshd username is
/// attacker-controlled and need not be valid UTF-8, and `read_to_string`
/// fails outright on one bad byte — since the caller only advances its
/// offset by the amount this returns, a hard failure there would make
/// the next tick reopen the file, seek to the exact same offset, and hit
/// the same bytes again, wedging the tailer on that offset forever.
/// `max_bytes` bounds the read regardless of how large a backlog piled
/// up since the last read. Only whole lines are included — a trailing
/// fragment (the writer hasn't flushed its terminating '\n' yet, or the
/// read was truncated by `max_bytes`) is left for the next call so it's
/// re-read complete rather than the line being silently skipped as an
/// unparsed partial.
///
/// `scratch` and `contents` are caller-owned buffers, cleared and reused
/// here rather than allocated fresh, since this runs on every watcher
/// tick — potentially many times per second during the exact log flood
/// this tool exists to detect.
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
        None => 0,
    };
    scratch.truncate(complete_len);

    // The doc comment's core promise: only whole lines go back, so the
    // caller's offset always advances to a line boundary and a trailing
    // fragment is never handed to the parser as if it were complete.
    debug_assert!(
        scratch.is_empty() || scratch.last() == Some(&b'\n'),
        "read_new_lines must only return whole, newline-terminated lines"
    );

    contents.clear();
    match std::str::from_utf8(scratch) {
        // The common case (a well-formed log) needs no extra copy beyond
        // what `push_str` does into the reused buffer.
        Ok(text) => contents.push_str(text),
        // Attacker-controlled bytes (e.g. a crafted username) can be
        // invalid UTF-8; fall back to the lossy, replacement-char path
        // only when that's actually needed.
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

/// How long to wait before retrying `nft add` for a network whose last
/// attempt failed. Without this, a stuck/misbehaving `nft` (each call
/// already allowed up to `NFT_TIMEOUT` to finish) gets re-invoked
/// synchronously on every subsequent matching log line for the same
/// still-unbanned offender, stalling the single log-parsing thread.
const BAN_RETRY_COOLDOWN: Duration = Duration::from_secs(30);

/// `bpf_ip` records whether `ban` actually made an eBPF entry, so sweep
/// doesn't re-derive that from `prefix == 32` and unban one that was
/// never made (e.g. a `/32` subnet_mask escalation ban).
struct BanEntry {
    banned_at: Instant,
    bpf_ip: Option<Ipv4Addr>,
}

/// Owns the nftables/eBPF handles and the set of currently-banned networks.
struct BanEnforcer {
    nft: Nft,
    ssh_bpf: Option<bpf::SshGuardBpf<'static>>,
    // Unbounded except by `ssh.timeout` expiry — mirrors nftables' own
    // persistent ruleset, which this struct stays in sync with.
    bans: HashMap<IpNetwork, BanEntry>,
    // Networks whose most recent `nft add` failed, and when — consulted by
    // `ban` to skip retrying within `BAN_RETRY_COOLDOWN`.
    failed_bans: HashMap<IpNetwork, Instant>,
    dry_run: bool,
}

impl BanEnforcer {
    /// Whether `ip` falls under any network already banned.
    fn covers(&self, ip: IpAddr) -> bool {
        self.bans.keys().any(|banned| banned.contains(ip))
    }

    /// Bans `network` unless already banned. Returns whether a new ban was
    /// issued. Dry-run updates `bans` bookkeeping without touching nftables.
    fn ban(&mut self, network: IpNetwork, bpf_ip: Option<Ipv4Addr>) -> bool {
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

            if let (Some(bpf), Some(ip)) = (self.ssh_bpf.as_mut(), bpf_ip)
                && let Err(err) = bpf.ban_ip(ip)
            {
                log::warn!("nft-blocked {network} but eBPF ban failed: {err:#}");
            }
        }

        self.bans.insert(
            network,
            BanEntry {
                banned_at: Instant::now(),
                bpf_ip,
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

                let bpf_ip = self.bans.get(&network).and_then(|entry| entry.bpf_ip);
                if let (Some(bpf), Some(ip)) = (self.ssh_bpf.as_mut(), bpf_ip)
                    && let Err(err) = bpf.unban_ip(ip)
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
    attempts: HashMap<IpAddr, Vec<Instant>>,
    subnet_attempts: HashMap<IpNetwork, HashMap<IpAddr, Instant>>,
    enforcer: BanEnforcer,
}

fn process_new_lines(
    line_buf: &str,
    state: &mut BanState,
    policy: &BanPolicy,
    geoip: &Option<GeoIp>,
) {
    for line in line_buf.lines() {
        let Some(login) = parser::parse(line) else {
            continue;
        };
        let ip = login.ip;

        let now = Instant::now();

        let list = state.attempts.entry(ip).or_default();

        list.push(now);

        list.retain(|timestamp| now.duration_since(*timestamp) < policy.window);

        if list.len() < policy.threshold {
            continue;
        }

        if policy.allowlist.iter().any(|net| net.contains(ip)) {
            log::debug!("{ip} exceeded threshold but is allowlisted; not banning");
            list.clear();
            continue;
        }

        let mask = match ip {
            IpAddr::V4(_) => policy.ipv4_mask,
            IpAddr::V6(_) => policy.ipv6_mask,
        };

        let Ok(network) = cidr::subnet(ip, mask) else {
            continue;
        };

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
            list.clear();
            continue;
        }

        // Already covered by a wider ban (e.g. subnet escalation).
        if state.enforcer.covers(ip) {
            list.clear();
            continue;
        }

        // eBPF's map is exact-match only, so only a full-width host
        // ban (/32, /128) has a matching in-kernel entry.
        let bpf_ip = match ip {
            IpAddr::V4(addr) if mask == 32 => Some(addr),
            _ => None,
        };

        if state.enforcer.ban(network, bpf_ip) {
            list.clear();
            log_ban(geoip, ip, network, policy.dry_run);
        }

        if policy.subnet_threshold > 0 {
            let subnet_mask = match ip {
                IpAddr::V4(_) => policy.subnet_mask,
                IpAddr::V6(_) => policy.subnet_mask_v6,
            };

            apply_subnet_escalation(state, policy, ip, subnet_mask, now);
        }
    }
}

/// Bans `ip`'s `subnet_mask`-sized network once `subnet_threshold` distinct
/// offenders have been seen within it. Each offender's own timestamp ages
/// out individually (see `sweep_stale_subnet_attempts`), so the count
/// reflects distinct offenders within the trailing window rather than an
/// idle timer that a single repeat offender can keep alive forever.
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

        // Only clear on a successful ban — an `nft` failure must not
        // silently reset escalation progress back to zero.
        if state.enforcer.ban(subnet, None) {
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

/// Bans any source whose in-kernel SYN counter (`ip_map`, snapshotted via
/// `poll_attempts`) has reached `threshold`, through the same nft/eBPF
/// ban-and-expire path used for log-based detections (`BanEnforcer::ban`
/// / `sweep_expired`). Keeping the ban *decision* in Rust rather than in
/// ssh_monitor.bpf.c means a kernel-observed SYN flood and a
/// log-observed auth failure are tracked, banned, and later unbanned
/// through one codepath instead of the kernel needing its own
/// (previously permanent, never-expiring) ban bookkeeping.
fn apply_xdp_autoban(
    enforcer: &mut BanEnforcer,
    policy: &BanPolicy,
    threshold: u64,
    geoip: &Option<GeoIp>,
) {
    let Some(bpf) = enforcer.ssh_bpf.as_ref() else {
        return;
    };

    let attempts = match bpf.poll_attempts() {
        Ok(attempts) => attempts,
        Err(err) => {
            log::warn!("failed polling eBPF SYN counters: {err:#}");
            return;
        }
    };

    for info in attempts {
        if info.count < threshold {
            continue;
        }

        let ip = IpAddr::V4(info.source);

        if policy.allowlist.iter().any(|net| net.contains(ip)) {
            continue;
        }

        let Ok(network) = cidr::subnet(ip, policy.ipv4_mask) else {
            continue;
        };

        // A wide enough ipv4_mask can ban allowlisted hosts that never
        // themselves offended.
        if policy
            .allowlist
            .iter()
            .any(|net| cidr::overlaps(net, &network))
        {
            log::warn!(
                "{ip} exceeded the in-kernel SYN threshold but banning {network} would cover \
                 an allowlisted network; skipping"
            );
            continue;
        }

        if enforcer.covers(ip) {
            continue; // already covered by a wider ban
        }

        // eBPF's map is exact-match only, so only a full-width host ban
        // (/32) has a matching in-kernel banned_map entry.
        let bpf_ip = (policy.ipv4_mask == 32).then_some(info.source);

        if enforcer.ban(network, bpf_ip) {
            log_ban(geoip, ip, network, policy.dry_run);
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

    fn temp_file_with(contents: &[u8]) -> std::fs::File {
        let mut file = tempfile::tempfile().expect("create temp file");
        file.write_all(contents).expect("write temp file");
        file.seek(SeekFrom::Start(0)).expect("seek temp file");
        file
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
        // Guards the buffer-reuse behind `read_new_lines`: a second, shorter
        // call must not leave any trailing content from the first call's
        // longer buffer.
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
            },
            ssh_bpf: None,
            bans: HashMap::new(),
            failed_bans: HashMap::new(),
            dry_run: true,
        }
    }

    fn dry_run_state() -> BanState {
        BanState {
            attempts: HashMap::new(),
            subnet_attempts: HashMap::new(),
            enforcer: dry_run_enforcer(),
        }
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
            ipv6_mask: 128,
            dry_run: true,
            subnet_threshold,
            subnet_mask: 24,
            subnet_mask_v6: 64,
        }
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
}
