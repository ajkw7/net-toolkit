use anyhow::{Context, Result};
use std::process::Command;
use std::time::{Duration, Instant};

const NFT_TIMEOUT: Duration = Duration::from_secs(10);

/// Handle for adding/removing entries in an nftables set via the `nft` CLI.
pub struct Nft {
    /// nftables address family (e.g. `"inet"`).
    pub family: String,
    /// nftables table name.
    pub table: String,
    /// nftables set name banned networks are added to/removed from.
    pub set: String,
}

impl Nft {
    /// Adds `cidr` as a banned element to the nftables set.
    pub fn add(&self, cidr: &str) -> Result<()> {
        let element = element(cidr)?;

        let status = run_with_timeout(
            Command::new("nft").args([
                "add",
                "element",
                &self.family,
                &self.table,
                &self.set,
                &element,
            ]),
            NFT_TIMEOUT,
        )
        .with_context(|| format!("unable to add nft entry for {cidr}"))?;

        if !status.success() {
            anyhow::bail!("nft add failed with status {status}");
        }

        Ok(())
    }

    /// Removes `cidr` from the nftables set (used when a ban expires).
    pub fn remove(&self, cidr: &str) -> Result<()> {
        let element = element(cidr)?;

        let status = run_with_timeout(
            Command::new("nft").args([
                "delete",
                "element",
                &self.family,
                &self.table,
                &self.set,
                &element,
            ]),
            NFT_TIMEOUT,
        )
        .with_context(|| format!("unable to remove nft entry for {cidr}"))?;

        if !status.success() {
            anyhow::bail!("nft delete failed with status {status}");
        }

        Ok(())
    }
}

/// Wraps `cidr` in nft's set-element braces, rejecting anything that isn't
/// plain CIDR syntax first — every current caller only ever passes
/// `IpNetwork::to_string()`, but this keeps a future caller from being
/// able to splice extra elements/syntax into the live set.
fn element(cidr: &str) -> Result<String> {
    if !cidr
        .chars()
        .all(|c| c.is_ascii_hexdigit() || matches!(c, '.' | ':' | '/'))
    {
        anyhow::bail!("refusing to pass non-CIDR text to nft: {cidr:?}");
    }
    Ok(format!("{{ {cidr} }}"))
}

/// Runs `cmd`, killing it and returning an error if it hasn't exited
/// within `timeout` — `Command::status()` blocks forever, and `nft` can
/// stall on netlink lock contention, so without this a stuck `nft` call
/// hangs the ban/sweep loop with no way for an operator to notice.
fn run_with_timeout(cmd: &mut Command, timeout: Duration) -> Result<std::process::ExitStatus> {
    let mut child = cmd.spawn().context("spawning nft")?;
    let deadline = Instant::now() + timeout;

    loop {
        if let Some(status) = child.try_wait().context("waiting on nft")? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            anyhow::bail!("nft did not exit within {timeout:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(test)]
mod tests {
    use super::element;

    #[test]
    fn element_accepts_plain_cidr() {
        assert_eq!(element("203.0.113.0/24").unwrap(), "{ 203.0.113.0/24 }");
        assert_eq!(element("2001:db8::/48").unwrap(), "{ 2001:db8::/48 }");
    }

    #[test]
    fn element_rejects_anything_else() {
        assert!(element("203.0.113.0/24 }; add rule ...").is_err());
        assert!(element("203.0.113.0/24, 10.0.0.0/8").is_err());
    }
}
