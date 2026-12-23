//! An SSH brute-force guard: [`watcher`] tails an sshd auth log,
//! [`parser`] extracts failed-login attempts, [`guard`] applies the
//! ban policy (thresholds, allowlist, subnet escalation, GeoIP via
//! [`geoip`]), and the decision is enforced through either
//! [`firewall`] (nftables, cross-platform-ish) or [`bpf`] (eBPF/XDP,
//! Linux-only — see that module's doc comment).

#![warn(missing_docs)]

use anyhow::Context;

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

/// The bans that are in the nftables sets of `config` right now, whether a
/// guard is running or not.
pub fn list(config: &str) -> anyhow::Result<Vec<firewall::LiveRange>> {
    let nft = firewall::Nft::from_config(&config::Config::load(config)?);
    let mut bans = nft.list(false)?;
    if nft.set_v6.is_some() {
        bans.extend(nft.list(true)?);
    }
    Ok(bans)
}

/// Lifts every ban inside `target` (an address or a CIDR network) and
/// returns what was lifted, see [`firewall::Nft::unban`]. A running guard
/// notices within 30 seconds; until then it doesn't count new failures from
/// there, and an eBPF ban stays in place.
pub fn unban(config: &str, target: &str) -> anyhow::Result<Vec<firewall::LiveRange>> {
    let nft = firewall::Nft::from_config(&config::Config::load(config)?);
    let network = config::parse_allowlist_entry(target)
        .with_context(|| format!("not an address or network: {target:?}"))?;
    nft.unban(&network)
}

/// Loads `config` and runs the watcher loop until interrupted, applying
/// the ban policy live unless `dry_run` is set (log decisions, don't
/// enforce them).
pub fn start(config: &str, dry_run: bool) -> anyhow::Result<()> {
    guard::run(config, dry_run)
}
