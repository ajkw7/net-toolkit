use anyhow::{Context, Result};
use ipnetwork::IpNetwork;
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const NFT_TIMEOUT: Duration = Duration::from_secs(10);

/// Handle for adding/removing entries in an nftables set via the `nft` CLI.
pub struct Nft {
    /// nftables address family (e.g. `"inet"`).
    pub family: String,
    /// nftables table name.
    pub table: String,
    /// nftables set name banned IPv4 networks are added to/removed from.
    pub set: String,
    /// Optional nftables set name banned IPv6 networks are added to/removed from.
    pub set_v6: Option<String>,
}

impl Nft {
    fn set_for_cidr(&self, cidr: &str) -> Result<&str> {
        let net: IpNetwork = cidr
            .parse()
            .with_context(|| format!("refusing to pass non-CIDR text to nft: {cidr:?}"))?;
        match net {
            IpNetwork::V4(_) => Ok(&self.set),
            IpNetwork::V6(_) => self.set_v6.as_deref().ok_or_else(|| {
                anyhow::anyhow!("cannot ban IPv6 network {cidr}: no `[nft].set_v6` configured")
            }),
        }
    }

    fn validate_target(&self, set_name: &str) -> Result<()> {
        if !matches!(
            self.family.as_str(),
            "ip" | "ip6" | "inet" | "arp" | "bridge" | "netdev"
        ) {
            anyhow::bail!("invalid nft family: {:?}", self.family);
        }
        for (label, val) in [("table", &self.table), ("set", &set_name.to_string())] {
            let mut chars = val.chars();
            let valid = chars
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
            if !valid {
                anyhow::bail!("invalid nft {label}: {val:?}");
            }
        }
        Ok(())
    }

    /// Adds `cidr` as a banned element to the nftables set.
    pub fn add(&self, cidr: &str) -> Result<()> {
        let set_name = self.set_for_cidr(cidr)?;
        self.validate_target(set_name)?;
        let element = element(cidr)?;

        let (status, stderr) = run_with_timeout(
            Command::new("nft").env("LC_ALL", "C").args([
                "add",
                "element",
                &self.family,
                &self.table,
                set_name,
                &element,
            ]),
            NFT_TIMEOUT,
        )
        .with_context(|| format!("unable to add nft entry for {cidr}"))?;

        if !status.success() {
            anyhow::bail!("nft add failed with status {status}: {}", stderr.trim());
        }

        Ok(())
    }

    /// Removes `cidr` from the nftables set (used when a ban expires).
    pub fn remove(&self, cidr: &str) -> Result<()> {
        let set_name = self.set_for_cidr(cidr)?;
        self.validate_target(set_name)?;
        let element = element(cidr)?;

        let (status, stderr) = run_with_timeout(
            Command::new("nft").env("LC_ALL", "C").args([
                "delete",
                "element",
                &self.family,
                &self.table,
                set_name,
                &element,
            ]),
            NFT_TIMEOUT,
        )
        .with_context(|| format!("unable to remove nft entry for {cidr}"))?;

        if !status.success() {
            // If the kernel's nftables set timeout already evicted this element,
            // treat "No such file or directory" as already removed so guard.rs
            // can clean up `self.bans` and XDP maps instead of retrying forever.
            if stderr.contains("No such file or directory") {
                log::debug!(
                    "nft delete element {cidr}: already absent ({})",
                    stderr.trim()
                );
                return Ok(());
            }
            anyhow::bail!("nft delete failed with status {status}: {}", stderr.trim());
        }

        Ok(())
    }
}

/// Wraps `cidr` in nft's set-element braces, first rejecting anything
/// that isn't a valid CIDR — every caller today only ever passes
/// `IpNetwork::to_string()`, but this stops a future caller from
/// splicing extra elements/syntax into the live set.
fn element(cidr: &str) -> Result<String> {
    if cidr.parse::<IpNetwork>().is_err() {
        anyhow::bail!("refusing to pass non-CIDR text to nft: {cidr:?}");
    }
    Ok(format!("{{ {cidr} }}"))
}

/// Runs `cmd`, killing it and erroring out if it hasn't exited within
/// `timeout` — `nft` can stall on netlink lock contention, and without
/// this a stuck call would hang the ban/sweep loop indefinitely.
fn run_with_timeout(
    cmd: &mut Command,
    timeout: Duration,
) -> Result<(std::process::ExitStatus, String)> {
    cmd.stdout(Stdio::null()).stderr(Stdio::piped());
    let mut child = cmd.spawn().context("spawning nft")?;
    let stderr_handle = child.stderr.take().map(|pipe| {
        std::thread::spawn(move || {
            let mut buf = String::new();
            let _ = pipe.take(8192).read_to_string(&mut buf);
            buf
        })
    });
    let deadline = Instant::now() + timeout;

    loop {
        if let Some(status) = child.try_wait().context("waiting on nft")? {
            let stderr = stderr_handle
                .and_then(|h| h.join().ok())
                .unwrap_or_default();
            return Ok((status, stderr));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            if let Some(h) = stderr_handle {
                let _ = h.join();
            }
            anyhow::bail!("nft did not exit within {timeout:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(test)]
mod tests {
    use super::{Nft, element};

    #[test]
    fn element_accepts_plain_cidr() {
        assert_eq!(element("203.0.113.0/24").unwrap(), "{ 203.0.113.0/24 }");
        assert_eq!(element("2001:db8::/48").unwrap(), "{ 2001:db8::/48 }");
    }

    #[test]
    fn element_rejects_anything_else() {
        assert!(element("").is_err());
        assert!(element("203.0.113.0/24 }; add rule ...").is_err());
        assert!(element("203.0.113.0/24, 10.0.0.0/8").is_err());
    }

    #[test]
    fn nft_rejects_invalid_target_identifiers_and_missing_v6_set() {
        let nft = Nft {
            family: "-f".to_string(),
            table: "filter".to_string(),
            set: "ssh_blacklist".to_string(),
            set_v6: None,
        };
        assert!(nft.add("203.0.113.0/24").is_err());

        let nft_bad_table = Nft {
            family: "inet".to_string(),
            table: "filter; flush".to_string(),
            set: "ssh_blacklist".to_string(),
            set_v6: None,
        };
        assert!(nft_bad_table.remove("203.0.113.0/24").is_err());
        assert!(nft_bad_table.add("2001:db8::/48").is_err());
    }
}
