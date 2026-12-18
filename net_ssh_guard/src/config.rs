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

    /// nftables set name that banned IPv4 networks are added to.
    #[serde(default)]
    pub set: String,

    /// Optional nftables set name that banned IPv6 networks are added to.
    #[serde(default)]
    pub set_v6: String,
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

    /// Effective nftables family, merged from `[nft].family`.
    #[serde(default)]
    pub nft_family: String,

    /// Effective nftables table, merged from `[nft].table`.
    #[serde(default)]
    pub nft_table: String,

    /// Effective nftables set, merged from `[nft].set`.
    #[serde(default)]
    pub nft_set: String,

    /// Effective IPv6 nftables set, merged from `[nft].set_v6`.
    #[serde(default)]
    pub nft_set_v6: String,

    /// How long a ban lasts before it's auto-lifted, in seconds; parsed
    /// from `ssh.timeout` via `merge_nested`. `0` means never.
    #[serde(default)]
    pub ban_seconds: u64,

    /// Hosts/networks that are never banned — CIDR, or a bare IP for a
    /// single host (e.g. an admin IP or monitoring probe). Parsed into
    /// `IpNetwork` once at load time by `parsed_allowlist`, not re-parsed
    /// per ban decision.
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

/// Mirrors `MAX_MONITORED_PORTS` in `bpf.rs`/`ssh_monitor.bpf.c`; kept
/// separate because this file must build even where `bpf.rs`'s Linux-only
/// module (which owns the real constant) isn't compiled.
const MAX_XDP_PORTS: usize = 16;

// Enforces the doc comment above at compile time, on Linux (the only
// platform where `bpf::MAX_MONITORED_PORTS` exists): editing one constant
// without the other now fails the build instead of letting `xdp.ports`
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

/// Fallback for `merge_nested` when neither top-level nor nested
/// `ssh.threshold` is set (both `0`, serde's default). A named constant
/// rather than `Config::default()` (never called by `Config::load`,
/// which fills gaps via each field's own `#[serde(default)]`) — a config
/// omitting `threshold` must not silently land on `0`, which would
/// instant-ban every failed login.
fn default_threshold() -> usize {
    5
}

fn default_window_seconds() -> u64 {
    60
}

fn default_subnet_mask_v6() -> u8 {
    // /48 is the typical single-customer IPv6 allocation (RFC 6177) —
    // the IPv6 analog of "one attacking host's /24" above, narrow enough
    // to contain collateral damage to roughly one subscriber.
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
            nft_set_v6: String::new(),
            ban_seconds: 0,
            allowlist: Vec::new(),

            ssh: SshConfig::default(),
            nft: NftConfig::default(),
            xdp: XdpConfig::default(),
        }
    }
}

/// Parses one `allowlist` entry; a bare IP (no `/prefix`) is treated as a
/// single host (`/32` or `/128`). IPv4-mapped IPv6 addresses/prefixes
/// (`::ffff:a.b.c.d`, prefix >= 96) are canonicalized to IPv4 so they match
/// `parser::parse`'s canonicalized `FailedLogin::ip`.
fn parse_allowlist_entry(entry: &str) -> Result<IpNetwork> {
    let net = entry
        .trim()
        .parse::<IpNetwork>()
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    if let IpNetwork::V6(v6) = net
        && v6.prefix() >= 96
        && let Some(v4) = v6.ip().to_ipv4_mapped()
    {
        return Ok(IpNetwork::V4(
            ipnetwork::Ipv4Network::new(v4, v6.prefix() - 96)
                .map_err(|err| anyhow::anyhow!("{err}"))?,
        ));
    }
    Ok(net)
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

fn is_valid_nft_family(family: &str) -> bool {
    matches!(family, "ip" | "ip6" | "inet" | "arp" | "bridge" | "netdev")
}

fn is_valid_nft_identifier(ident: &str) -> bool {
    let mut chars = ident.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

impl Config {
    /// Loads and validates a config file, failing fast — before
    /// `guard::run`'s watcher/nft/eBPF setup starts — on anything that
    /// would otherwise surface as a confusing runtime error later (e.g.
    /// an unparseable `allowlist` entry, or an out-of-range subnet mask).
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

        // Floors, not just ceilings: an unintended mask of 0 (a typo, or
        // serde's zero default) would ban 0.0.0.0/0 or ::/0 on the first
        // offender — a mass lockout, not just an attacker block.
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
        if self.subnet_mask > self.ipv4_mask {
            anyhow::bail!(
                "`subnet_mask` ({}) must be <= `ipv4_mask` ({})",
                self.subnet_mask,
                self.ipv4_mask
            );
        }
        if self.subnet_mask_v6 > self.ipv6_mask {
            anyhow::bail!(
                "`subnet_mask_v6` ({}) must be <= `ipv6_mask` ({})",
                self.subnet_mask_v6,
                self.ipv6_mask
            );
        }

        if !is_valid_nft_family(&self.nft_family) {
            anyhow::bail!(
                "`nft_family` must be one of ip, ip6, inet, arp, bridge, netdev (got {:?})",
                self.nft_family
            );
        }
        if !is_valid_nft_identifier(&self.nft_table) || !is_valid_nft_identifier(&self.nft_set) {
            anyhow::bail!(
                "`nft_table` and `nft_set` must be valid identifiers (got table={:?}, set={:?})",
                self.nft_table,
                self.nft_set
            );
        }
        if !self.nft_set_v6.is_empty() && !is_valid_nft_identifier(&self.nft_set_v6) {
            anyhow::bail!(
                "`nft_set_v6` must be a valid identifier (got {:?})",
                self.nft_set_v6
            );
        }

        if self.xdp.ports.len() > MAX_XDP_PORTS {
            anyhow::bail!(
                "`xdp.ports` supports at most {MAX_XDP_PORTS} entries, got {}",
                self.xdp.ports.len()
            );
        }
        if self.xdp.ports.contains(&0) {
            anyhow::bail!("`xdp.ports` cannot contain port 0");
        }

        // Surface parse errors at load time, not on the first ban
        // decision that would otherwise silently no-op.
        self.parsed_allowlist()?;

        // Unparseable (vs. unset) must not silently fall back to "never
        // expires" — the more dangerous default. A zero duration also
        // silently disables ban expiry.
        if !self.ssh.timeout.trim().is_empty() {
            match parse_duration_seconds(&self.ssh.timeout) {
                None => anyhow::bail!(
                    "`ssh.timeout` {:?} is not a valid duration",
                    self.ssh.timeout
                ),
                Some(0) => anyhow::bail!("`ssh.timeout` must be greater than 0"),
                Some(_) => {}
            }
        }

        Ok(())
    }

    /// Parses `allowlist` into `IpNetwork`s. Called from `validate` (so a
    /// bad entry fails at startup) and again by `guard::run` for the
    /// actual check list — cheap to redo since it's once per process, not
    /// per ban decision.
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

        if self.nft_set_v6.is_empty() {
            self.nft_set_v6.clone_from(&self.nft.set_v6);
        }

        if self.ban_seconds == 0
            && let Some(seconds) = parse_duration_seconds(&self.ssh.timeout)
        {
            self.ban_seconds = seconds;
        }

        // The point of the fallback chains above: omitting threshold/window
        // must land on the defaults, never serde's zero (see
        // `default_threshold`'s doc for why 0 is dangerous, not just wrong).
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
        // Regression: omitting both top-level and `ssh.*` threshold/window
        // used to leave both at 0, instant-banning every failed login
        // (see default_threshold's doc comment).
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
    fn allowlist_canonicalizes_ipv4_mapped_ipv6_entries() {
        let config = Config {
            allowlist: vec![
                "::ffff:10.0.0.5".to_string(),
                "::ffff:192.168.1.0/120".to_string(),
            ],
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
                .contains("192.168.1.42".parse().unwrap())
        );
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

    #[test]
    fn validate_rejects_invalid_nft_identifiers_and_family() {
        let bad_family = Config {
            log_file: "/var/log/auth.log".to_string(),
            nft_family: "-f".to_string(),
            nft_table: "filter".to_string(),
            nft_set: "ssh_blacklist".to_string(),
            ..Config::default()
        };
        assert!(bad_family.validate().is_err());

        let bad_table = Config {
            log_file: "/var/log/auth.log".to_string(),
            nft_family: "inet".to_string(),
            nft_table: "filter; flush ruleset".to_string(),
            nft_set: "ssh_blacklist".to_string(),
            ..Config::default()
        };
        assert!(bad_table.validate().is_err());

        let bad_set = Config {
            log_file: "/var/log/auth.log".to_string(),
            nft_family: "inet".to_string(),
            nft_table: "filter".to_string(),
            nft_set: "-set".to_string(),
            ..Config::default()
        };
        assert!(bad_set.validate().is_err());
    }

    #[test]
    fn validate_rejects_zero_timeout_zero_port_and_inverted_subnet_masks() {
        let mut zero_timeout = Config {
            log_file: "/var/log/auth.log".to_string(),
            nft_family: "inet".to_string(),
            nft_table: "filter".to_string(),
            nft_set: "ssh_blacklist".to_string(),
            ..Config::default()
        };
        zero_timeout.ssh.timeout = "0s".to_string();
        assert!(zero_timeout.validate().is_err());

        let mut zero_port = Config {
            log_file: "/var/log/auth.log".to_string(),
            nft_family: "inet".to_string(),
            nft_table: "filter".to_string(),
            nft_set: "ssh_blacklist".to_string(),
            ..Config::default()
        };
        zero_port.xdp.ports = vec![22, 0];
        assert!(zero_port.validate().is_err());

        let inverted_mask = Config {
            log_file: "/var/log/auth.log".to_string(),
            nft_family: "inet".to_string(),
            nft_table: "filter".to_string(),
            nft_set: "ssh_blacklist".to_string(),
            ipv4_mask: 24,
            subnet_mask: 28,
            ..Config::default()
        };
        assert!(inverted_mask.validate().is_err());
    }
}
