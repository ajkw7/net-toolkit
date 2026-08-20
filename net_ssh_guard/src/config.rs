use anyhow::{Context, Result};
use ipnetwork::IpNetwork;
use serde::Deserialize;
use std::fs;

/// `[ssh]` section: nested fallbacks for the top-level threshold/window, plus ban expiry.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshConfig {
    /// Fallback for the top-level `window_seconds` if that's unset (`window` alias accepted).
    #[serde(default, alias = "window")]
    pub window_seconds: u64,

    /// Fallback for the top-level `threshold` if that's unset.
    #[serde(default)]
    pub threshold: usize,

    /// How long a ban lasts before it's auto-lifted (e.g. `"15m"`, `"1h"`, `"2d"`, or plain seconds); empty means never.
    #[serde(default)]
    pub timeout: String,
}

/// Optional in-kernel (XDP/eBPF) SYN-flood auto-ban, alongside the
/// nftables blocking driven by log parsing. `syn_threshold: 0` (the
/// default) leaves it disabled — matching `ssh_monitor.bpf.c`'s own
/// "threshold == 0 means disabled" convention — so an existing config
/// file that doesn't mention `[xdp]` at all keeps today's behavior
/// exactly.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XdpConfig {
    /// SYN count within `window_seconds` that triggers an in-kernel auto-ban; `0` disables it.
    #[serde(default)]
    pub syn_threshold: u64,

    /// Sliding window, in seconds, `syn_threshold` is measured over; falls back to 10s if unset.
    #[serde(default)]
    pub window_seconds: u64,

    /// TCP destination ports to monitor; empty means just port 22 (capped at `MAX_XDP_PORTS`).
    #[serde(default)]
    pub ports: Vec<u16>,
}

/// `[nft]` section: identifies the nftables table/set that bans are written to.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NftConfig {
    /// nftables address family (e.g. `"inet"`).
    #[serde(default)]
    pub family: String,

    /// nftables table name.
    #[serde(default)]
    pub table: String,

    /// nftables set name that banned networks are added to.
    #[serde(default)]
    pub set: String,
}

/// Top-level configuration loaded from `config.toml`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Path to the sshd auth log to tail.
    #[serde(default)]
    pub log_file: String,

    /// Network interface XDP/eBPF attaches to (Linux only).
    #[serde(default)]
    pub interface: String,

    /// Optional path to a MaxMind GeoLite2-City `.mmdb` file; empty disables GeoIP enrichment.
    #[serde(default)]
    pub geoip_db: String,

    /// Failed attempts from one IP within `window_seconds` before it's banned.
    #[serde(default)]
    pub threshold: usize,

    /// Sliding window, in seconds, `threshold` is measured over.
    #[serde(default)]
    pub window_seconds: u64,

    /// Distinct offending IPs within a subnet before the whole subnet is banned; `0` disables it.
    #[serde(default)]
    pub subnet_threshold: usize,

    /// Prefix length an IPv4 ban covers (default `/32`, just the offending host).
    #[serde(default = "default_ipv4_mask")]
    pub ipv4_mask: u8,

    /// Prefix length an IPv6 ban covers (default `/128`).
    #[serde(default = "default_ipv6_mask")]
    pub ipv6_mask: u8,

    /// IPv4 prefix length used to group offenders for subnet escalation (default `/24`).
    #[serde(default = "default_subnet_mask")]
    pub subnet_mask: u8,

    /// IPv6 prefix length used to group offenders for subnet escalation (default `/48`).
    #[serde(default = "default_subnet_mask_v6")]
    pub subnet_mask_v6: u8,

    // Flat nft values used by guard.rs
    /// Effective nftables family, merged from `[nft].family`.
    #[serde(default)]
    pub nft_family: String,

    /// Effective nftables table, merged from `[nft].table`.
    #[serde(default)]
    pub nft_table: String,

    /// Effective nftables set, merged from `[nft].set`.
    #[serde(default)]
    pub nft_set: String,

    // How long a ban lasts before guard.rs automatically lifts it, in
    // seconds. Parsed from `ssh.timeout` (see `merge_nested`); `0`
    // (the default) means bans never expire on their own, matching
    // the tool's original behavior for anyone who hasn't set it.
    /// How long a ban lasts before it's auto-lifted, in seconds; `0` means it never expires.
    #[serde(default)]
    pub ban_seconds: u64,

    // Hosts/networks that are never banned, regardless of how many
    // failed attempts they rack up — e.g. an admin's own static IP, a
    // monitoring probe, or a jump box that legitimately retries logins.
    // CIDR strings (a bare IP is parsed as a /32 or /128). Validated
    // (and parsed into `IpNetwork`) once at load time in
    // `parsed_allowlist`, rather than re-parsed on every ban decision.
    /// Hosts/networks that are never banned (CIDR strings, or a bare IP for a single host).
    #[serde(default)]
    pub allowlist: Vec<String>,

    /// Nested `[ssh]` overrides (see [`SshConfig`]).
    #[serde(default)]
    pub ssh: SshConfig,

    /// Nested `[nft]` settings (see [`NftConfig`]).
    #[serde(default)]
    pub nft: NftConfig,

    /// Nested `[xdp]` SYN-flood auto-ban settings (see [`XdpConfig`]).
    #[serde(default)]
    pub xdp: XdpConfig,
}

/// Must match `MAX_MONITORED_PORTS` in `bpf.rs`/`ssh_monitor.bpf.c`; kept
/// as a separate constant here since this file has to stay buildable on
/// every platform, including ones where `bpf.rs`'s Linux-only module
/// (which owns the real constant) isn't compiled at all.
const MAX_XDP_PORTS: usize = 16;

// Enforces the doc comment above at compile time (on Linux, the only
// platform where `bpf::MAX_MONITORED_PORTS` — the constant this must
// track — actually exists): a future edit to one constant without the
// other now fails the build instead of silently letting `xdp.ports`
// validate against a limit `encode_guard_config` won't actually honor.
#[cfg(target_os = "linux")]
const _: () = assert!(
    MAX_XDP_PORTS == crate::bpf::MAX_MONITORED_PORTS,
    "MAX_XDP_PORTS (config.rs) must match MAX_MONITORED_PORTS (bpf.rs)"
);

fn default_ipv4_mask() -> u8 {
    32
}

fn default_ipv6_mask() -> u8 {
    128
}

fn default_subnet_mask() -> u8 {
    24
}

/// Fallback used by `merge_nested` when neither the top-level nor the
/// nested `ssh.threshold` set anything (both are `0`, serde's default
/// for a missing `usize`). Kept as a named constant, rather than
/// relying on `Config::default()` (which `Config::load` never calls —
/// `toml::from_str` fills gaps via each field's own `#[serde(default)]`
/// instead), so a config file that omits `threshold` entirely doesn't
/// silently end up with a `0` that makes every single failed login an
/// instant ban.
fn default_threshold() -> usize {
    5
}

fn default_window_seconds() -> u64 {
    60
}

fn default_subnet_mask_v6() -> u8 {
    // /48 is the typical single-customer allocation size for IPv6 (RFC
    // 6177), the rough IPv6 analog of "one attacking host's /24" for
    // IPv4 above — narrow enough to contain collateral damage to
    // roughly one subscriber's worth of address space.
    48
}

impl Default for Config {
    fn default() -> Self {
        Self {
            log_file: String::new(),
            interface: String::new(),
            geoip_db: String::new(),

            threshold: default_threshold(),
            window_seconds: default_window_seconds(),

            subnet_threshold: 0,

            ipv4_mask: default_ipv4_mask(),
            ipv6_mask: default_ipv6_mask(),
            subnet_mask: default_subnet_mask(),
            subnet_mask_v6: default_subnet_mask_v6(),

            nft_family: String::new(),
            nft_table: String::new(),
            nft_set: String::new(),
            ban_seconds: 0,
            allowlist: Vec::new(),

            ssh: SshConfig::default(),
            nft: NftConfig::default(),
            xdp: XdpConfig::default(),
        }
    }
}

/// Parses one `allowlist` entry; a bare IP (no `/prefix`) is treated as a
/// single host (`/32` or `/128`).
fn parse_allowlist_entry(entry: &str) -> Result<IpNetwork> {
    entry
        .trim()
        .parse::<IpNetwork>()
        .map_err(|err| anyhow::anyhow!("{err}"))
}

/// Parses a duration string like `"15m"`, `"1h"`, `"2d"`, or a bare
/// `"900"` (seconds). Returns `None` for empty/unparseable input so
/// callers can fall back to "no expiry" rather than erroring out over
/// an optional setting.
fn parse_duration_seconds(text: &str) -> Option<u64> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }

    let (number, multiplier) = match text.chars().last() {
        Some('s') => (&text[..text.len() - 1], 1),
        Some('m') => (&text[..text.len() - 1], 60),
        Some('h') => (&text[..text.len() - 1], 60 * 60),
        Some('d') => (&text[..text.len() - 1], 60 * 60 * 24),
        _ => (text, 1),
    };

    number.trim().parse::<u64>().ok()?.checked_mul(multiplier)
}

impl Config {
    /// Loads and validates a config file. Fails fast (before the
    /// watcher/nft/eBPF setup in `guard::run` ever starts) on anything
    /// that would otherwise surface as a much more confusing runtime
    /// error later — e.g. an unparseable `allowlist` entry that would
    /// silently never match anything, or a subnet mask wider than the
    /// address family allows.
    pub fn load(path: &str) -> Result<Self> {
        let data =
            fs::read_to_string(path).with_context(|| format!("reading config file {path}"))?;

        let mut config: Self =
            toml::from_str(&data).with_context(|| format!("parsing config file {path}"))?;

        config.merge_nested();
        config.validate()?;

        Ok(config)
    }

    fn validate(&self) -> Result<()> {
        if self.log_file.is_empty() {
            anyhow::bail!("`log_file` must be set");
        }

        // Floors, not just address-family ceilings: an unintended mask of 0
        // (e.g. a typo, or a field left at serde's zero default) would ban
        // 0.0.0.0/0 or ::/0 on the very first offender — a mass lockout of
        // every legitimate user, not just the attacker.
        const MIN_IPV4_MASK: u8 = 8;
        const MIN_IPV6_MASK: u8 = 32;

        if !(MIN_IPV4_MASK..=32).contains(&self.ipv4_mask) {
            anyhow::bail!(
                "`ipv4_mask` must be {MIN_IPV4_MASK}-32, got {}",
                self.ipv4_mask
            );
        }
        if !(MIN_IPV6_MASK..=128).contains(&self.ipv6_mask) {
            anyhow::bail!(
                "`ipv6_mask` must be {MIN_IPV6_MASK}-128, got {}",
                self.ipv6_mask
            );
        }
        if !(MIN_IPV4_MASK..=32).contains(&self.subnet_mask) {
            anyhow::bail!(
                "`subnet_mask` must be {MIN_IPV4_MASK}-32, got {}",
                self.subnet_mask
            );
        }
        if !(MIN_IPV6_MASK..=128).contains(&self.subnet_mask_v6) {
            anyhow::bail!(
                "`subnet_mask_v6` must be {MIN_IPV6_MASK}-128, got {}",
                self.subnet_mask_v6
            );
        }

        if self.nft_family.is_empty() || self.nft_table.is_empty() || self.nft_set.is_empty() {
            anyhow::bail!(
                "nft family/table/set must all be set (got family={:?}, table={:?}, set={:?})",
                self.nft_family,
                self.nft_table,
                self.nft_set
            );
        }

        if self.xdp.ports.len() > MAX_XDP_PORTS {
            anyhow::bail!(
                "`xdp.ports` supports at most {MAX_XDP_PORTS} entries, got {}",
                self.xdp.ports.len()
            );
        }

        // Parsing errors surface here, at load time, rather than the
        // first time a matching ban decision silently no-ops later.
        self.parsed_allowlist()?;

        // An unparseable (as opposed to unset) timeout must not silently
        // fall back to "bans never expire" — the more dangerous default.
        if !self.ssh.timeout.trim().is_empty()
            && parse_duration_seconds(&self.ssh.timeout).is_none()
        {
            anyhow::bail!(
                "`ssh.timeout` {:?} is not a valid duration",
                self.ssh.timeout
            );
        }

        Ok(())
    }

    /// Parses `allowlist` into `IpNetwork`s once. Called from
    /// `validate` (so a bad entry fails at startup) and again by
    /// `guard::run` to get the actual list to check bans against —
    /// cheap to redo since it only runs once per process, not per
    /// packet/ban decision.
    pub fn parsed_allowlist(&self) -> Result<Vec<IpNetwork>> {
        self.allowlist
            .iter()
            .map(|entry| {
                parse_allowlist_entry(entry)
                    .with_context(|| format!("invalid allowlist entry {entry:?}"))
            })
            .collect()
    }

    fn merge_nested(&mut self) {
        if self.threshold == 0 {
            self.threshold = self.ssh.threshold;
        }
        if self.threshold == 0 {
            self.threshold = default_threshold();
        }

        if self.window_seconds == 0 {
            self.window_seconds = self.ssh.window_seconds;
        }
        if self.window_seconds == 0 {
            self.window_seconds = default_window_seconds();
        }

        if self.nft_family.is_empty() {
            self.nft_family.clone_from(&self.nft.family);
        }

        if self.nft_table.is_empty() {
            self.nft_table.clone_from(&self.nft.table);
        }

        if self.nft_set.is_empty() {
            self.nft_set.clone_from(&self.nft.set);
        }

        if self.ban_seconds == 0
            && let Some(seconds) = parse_duration_seconds(&self.ssh.timeout)
        {
            self.ban_seconds = seconds;
        }

        // The whole point of the two fallback chains above: a config that
        // omits threshold/window entirely must land on `default_threshold`/
        // `default_window_seconds`, never leave serde's zero default in
        // place (see `default_threshold`'s doc comment for why a 0
        // threshold — instant-ban on the very first failed login — would
        // be dangerous rather than merely wrong).
        debug_assert_ne!(
            self.threshold, 0,
            "merge_nested must not leave threshold at 0"
        );
        debug_assert_ne!(
            self.window_seconds, 0,
            "merge_nested must not leave window_seconds at 0"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_seconds() {
        assert_eq!(parse_duration_seconds("900"), Some(900));
    }

    #[test]
    fn parses_suffixed_durations() {
        assert_eq!(parse_duration_seconds("15m"), Some(900));
        assert_eq!(parse_duration_seconds("1h"), Some(3600));
        assert_eq!(parse_duration_seconds("2d"), Some(172_800));
    }

    #[test]
    fn empty_or_invalid_duration_is_none() {
        assert_eq!(parse_duration_seconds(""), None);
        assert_eq!(parse_duration_seconds("banana"), None);
    }

    #[test]
    fn merge_nested_falls_back_to_sane_defaults_instead_of_zero() {
        // Regression test: a config that specifies neither top-level
        // nor `ssh.*` threshold/window used to leave both at serde's
        // `0` default, which turns every single failed login into an
        // instant ban (see default_threshold's doc comment).
        let mut config = Config {
            threshold: 0,
            window_seconds: 0,
            ..Config::default()
        };
        config.ssh.threshold = 0;
        config.ssh.window_seconds = 0;

        config.merge_nested();

        assert_eq!(config.threshold, default_threshold());
        assert_eq!(config.window_seconds, default_window_seconds());
    }

    #[test]
    fn allowlist_accepts_bare_ips_and_cidrs() {
        let config = Config {
            allowlist: vec!["10.0.0.5".to_string(), "192.168.0.0/16".to_string()],
            ..Config::default()
        };

        let parsed = config.parsed_allowlist().unwrap();
        assert_eq!(parsed.len(), 2);
        assert!(
            parsed
                .first()
                .unwrap()
                .contains("10.0.0.5".parse().unwrap())
        );
        assert!(
            parsed
                .get(1)
                .unwrap()
                .contains("192.168.1.1".parse().unwrap())
        );
    }

    #[test]
    fn allowlist_rejects_garbage_entries() {
        let config = Config {
            allowlist: vec!["not-an-ip".to_string()],
            ..Config::default()
        };

        assert!(config.parsed_allowlist().is_err());
    }

    #[test]
    fn validate_rejects_too_many_xdp_ports() {
        let config = Config {
            log_file: "/var/log/auth.log".to_string(),
            nft_family: "inet".to_string(),
            nft_table: "filter".to_string(),
            nft_set: "ssh_blacklist".to_string(),
            xdp: XdpConfig {
                ports: vec![0; MAX_XDP_PORTS + 1],
                ..Default::default()
            },
            ..Config::default()
        };

        assert!(config.validate().is_err());
    }

    #[test]
    fn xdp_disabled_by_default() {
        assert_eq!(Config::default().xdp.syn_threshold, 0);
    }

    #[test]
    fn validate_rejects_a_mask_of_zero() {
        let config = Config {
            log_file: "/var/log/auth.log".to_string(),
            nft_family: "inet".to_string(),
            nft_table: "filter".to_string(),
            nft_set: "ssh_blacklist".to_string(),
            ipv4_mask: 0,
            ..Config::default()
        };

        assert!(config.validate().is_err());
    }

    #[test]
    fn validate_rejects_missing_log_file() {
        let config = Config {
            nft_family: "inet".to_string(),
            nft_table: "filter".to_string(),
            nft_set: "ssh_blacklist".to_string(),
            ..Config::default()
        };

        assert!(config.validate().is_err());
    }

    #[test]
    fn validate_rejects_missing_nft_settings() {
        let config = Config {
            log_file: "/var/log/auth.log".to_string(),
            ..Config::default()
        };

        assert!(config.validate().is_err());
    }

    #[test]
    fn validate_accepts_a_well_formed_config() {
        let config = Config {
            log_file: "/var/log/auth.log".to_string(),
            nft_family: "inet".to_string(),
            nft_table: "filter".to_string(),
            nft_set: "ssh_blacklist".to_string(),
            ..Config::default()
        };

        assert!(config.validate().is_ok());
    }

    #[test]
    fn merge_nested_still_prefers_an_explicit_ssh_override() {
        let mut config = Config {
            threshold: 0,
            window_seconds: 0,
            ..Config::default()
        };
        config.ssh.threshold = 10;
        config.ssh.window_seconds = 120;

        config.merge_nested();

        assert_eq!(config.threshold, 10);
        assert_eq!(config.window_seconds, 120);
    }
}
