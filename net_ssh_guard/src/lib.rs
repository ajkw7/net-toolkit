//! An SSH brute-force guard: [`watcher`] tails an sshd auth log,
//! [`parser`] extracts failed-login attempts, [`guard`] applies the
//! ban policy (thresholds, allowlist, subnet escalation, GeoIP via
//! [`geoip`]), and the decision is enforced through either
//! [`firewall`] (nftables, cross-platform-ish) or [`bpf`] (eBPF/XDP,
//! Linux-only — see that module's doc comment).

#![warn(missing_docs)]

/// In-kernel XDP/eBPF SYN-flood monitoring and ban enforcement (Linux-only; stub elsewhere).
pub mod bpf;
/// Subnet/CIDR helpers for masking an IP down to its network base.
pub mod cidr;
/// Loads and validates `config.toml`.
pub mod config;
/// nftables-based ban enforcement via the `nft` CLI.
pub mod firewall;
/// GeoIP country lookups used to enrich ban log lines.
pub mod geoip;
/// Ties the watcher, parser, and ban policy together into the main run loop.
pub mod guard;
/// Extracts failed-login attempts from sshd auth log lines.
pub mod parser;
/// Tails a file and invokes a callback on every change.
pub mod watcher;

/// Loads `config` and runs the watcher loop until interrupted, applying
/// the ban policy live unless `dry_run` is set (log decisions, don't
/// enforce them).
pub fn start(config: &str, dry_run: bool) -> anyhow::Result<()> {
    guard::run(config, dry_run)
}
