use crate::config::Config;
use anyhow::{Context, Result};
use ipnetwork::IpNetwork;
use serde_json::Value;
use std::fmt;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const NFT_TIMEOUT: Duration = Duration::from_secs(10);

/// Most output read from `nft`; a cut-off listing fails to parse.
const MAX_NFT_OUTPUT: u64 = 64 * 1024 * 1024;

/// One element of a live set: every address from `first` to `last`.
/// `auto-merge` can join several bans into one element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveRange {
    first: IpAddr,
    last: IpAddr,
    timeout: Option<Duration>,
    expires_in: Option<Duration>,
}

impl LiveRange {
    /// The range of a single address.
    pub fn host(address: IpAddr) -> Self {
        Self::between(address, address)
    }

    fn between(first: IpAddr, last: IpAddr) -> Self {
        Self {
            first,
            last,
            timeout: None,
            expires_in: None,
        }
    }

    /// How long until nftables removes it by itself; `None` if it won't.
    pub fn expires_in(&self) -> Option<Duration> {
        self.expires_in
    }

    /// How long ago it was added; `None` if it has no timeout to tell by.
    pub fn age(&self) -> Option<Duration> {
        self.timeout?.checked_sub(self.expires_in?)
    }

    /// The part of this range that is inside `network`, if any.
    fn overlap(&self, network: &IpNetwork) -> Option<Self> {
        if self.first.is_ipv4() != network.is_ipv4() {
            return None;
        }
        let first = self.first.max(network.network());
        let last = self.last.min(network.broadcast());
        (first <= last).then_some(Self {
            first,
            last,
            ..*self
        })
    }

    /// The fewest networks that together are exactly this range.
    pub fn networks(&self) -> Vec<IpNetwork> {
        let (mut first, last, bits) = match (self.first, self.last) {
            (IpAddr::V4(first), IpAddr::V4(last)) => {
                (u128::from(first.to_bits()), u128::from(last.to_bits()), 32)
            }
            (IpAddr::V6(first), IpAddr::V6(last)) => (first.to_bits(), last.to_bits(), 128),
            _ => return Vec::new(),
        };
        let mut networks = Vec::new();
        while first <= last {
            // The largest block that starts at `first` and ends by `last`.
            let fits = (last - first).checked_add(1).map_or(128, u128::ilog2);
            let host_bits = first.trailing_zeros().min(fits).min(bits);
            let address = if bits == 32 {
                u32::try_from(first).map(|v4| IpAddr::V4(Ipv4Addr::from_bits(v4)))
            } else {
                Ok(IpAddr::V6(Ipv6Addr::from_bits(first)))
            };
            let (Ok(address), Ok(prefix)) = (address, u8::try_from(bits - host_bits)) else {
                break;
            };
            networks.extend(IpNetwork::new(address, prefix));
            let next = 1u128
                .checked_shl(host_bits)
                .and_then(|size| first.checked_add(size));
            let Some(next) = next else {
                break;
            };
            first = next;
        }
        networks
    }

    /// Whether all of `network` is inside this range.
    pub fn covers(&self, network: &IpNetwork) -> bool {
        self.first.is_ipv4() == network.is_ipv4()
            && self.first <= network.network()
            && network.broadcast() <= self.last
    }
}

/// A single address, a network, or `first-last`; also what `nft` accepts.
impl fmt::Display for LiveRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.first == self.last {
            return write!(f, "{}", self.first);
        }
        match self.networks().as_slice() {
            [network] => write!(f, "{network}"),
            _ => write!(f, "{}-{}", self.first, self.last),
        }
    }
}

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
    pub(crate) fn from_config(cfg: &Config) -> Self {
        Self {
            family: cfg.nft_family.clone(),
            table: cfg.nft_table.clone(),
            set: cfg.nft_set.clone(),
            set_v6: (!cfg.nft_set_v6.is_empty()).then(|| cfg.nft_set_v6.clone()),
        }
    }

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

    /// Reads the elements that are in the live IPv4 or IPv6 set right now.
    pub fn list(&self, ipv6: bool) -> Result<Vec<LiveRange>> {
        let set_name = if ipv6 {
            self.set_v6
                .as_deref()
                .context("no `[nft].set_v6` configured")?
        } else {
            &self.set
        };
        self.validate_target(set_name)?;
        let (status, stdout, stderr) = run_with_timeout(
            Command::new("nft").env("LC_ALL", "C").args([
                "-j",
                "list",
                "set",
                &self.family,
                &self.table,
                set_name,
            ]),
            NFT_TIMEOUT,
        )
        .with_context(|| format!("unable to list nft set {set_name}"))?;
        if !status.success() {
            anyhow::bail!("nft list failed with status {status}: {}", stderr.trim());
        }
        parse_set(&stdout).with_context(|| format!("reading nft set {set_name}"))
    }

    /// Adds `cidr` as a banned element to the nftables set.
    pub fn add(&self, cidr: &str) -> Result<()> {
        let set_name = self.set_for_cidr(cidr)?;
        self.validate_target(set_name)?;
        let element = element(cidr)?;

        let (status, _, stderr) = run_with_timeout(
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
        self.delete_element(self.set_for_cidr(cidr)?, cidr, &element(cidr)?)
    }

    /// Lifts every ban inside `target`, and returns what was lifted: nothing
    /// if `target` wasn't banned. If only a part of an element is inside,
    /// only that part is removed, which takes `auto-merge` and nftables
    /// 1.0.3 or newer.
    pub fn unban(&self, target: &IpNetwork) -> Result<Vec<LiveRange>> {
        let ipv6 = target.is_ipv6();
        unban_with(
            target,
            || self.list(ipv6),
            |range| {
                let set_name = self.set_for_cidr(&target.to_string())?;
                self.delete_element(set_name, &range.to_string(), &format!("{{ {range} }}"))
            },
        )
    }

    fn delete_element(&self, set_name: &str, what: &str, element: &str) -> Result<()> {
        self.validate_target(set_name)?;
        let (status, _, stderr) = run_with_timeout(
            Command::new("nft").env("LC_ALL", "C").args([
                "delete",
                "element",
                &self.family,
                &self.table,
                set_name,
                element,
            ]),
            NFT_TIMEOUT,
        )
        .with_context(|| format!("unable to remove nft entry for {what}"))?;

        if !status.success() {
            // If the kernel's nftables set timeout already evicted this element,
            // treat "No such file or directory" as already removed so guard.rs
            // can clean up `self.bans` and XDP maps instead of retrying forever.
            if stderr.contains("No such file or directory") {
                log::debug!(
                    "nft delete element {what}: already absent ({})",
                    stderr.trim()
                );
                return Ok(());
            }
            anyhow::bail!("nft delete failed with status {status}: {}", stderr.trim());
        }

        Ok(())
    }
}

/// [`Nft::unban`], given how to list the live set and remove a range from it.
fn unban_with(
    target: &IpNetwork,
    list: impl Fn() -> Result<Vec<LiveRange>>,
    remove: impl Fn(&LiveRange) -> Result<()>,
) -> Result<Vec<LiveRange>> {
    let banned = || -> Result<Vec<LiveRange>> {
        let live = list()?;
        Ok(live.iter().filter_map(|r| r.overlap(target)).collect())
    };
    let lifted = banned()?;
    for range in &lifted {
        remove(range)?;
    }
    // `nft` reports an element it can't split like one that is already gone.
    if !lifted.is_empty()
        && let Some(left) = banned()?.first()
    {
        anyhow::bail!("{left} is still banned: nft did not remove it from the set");
    }
    Ok(lifted)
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

/// Parses the output of `nft -j list set`. Anything unexpected is an error,
/// so that a ban is never taken for missing because it wasn't understood.
pub(crate) fn parse_set(json: &str) -> Result<Vec<LiveRange>> {
    let root: Value = serde_json::from_str(json).context("invalid JSON")?;
    let set = root
        .get("nftables")
        .and_then(Value::as_array)
        .and_then(|items| items.iter().find_map(|item| item.get("set")))
        .context("no set in the output")?;
    let set_timeout = seconds(set.get("timeout"));
    match set.get("elem") {
        None => Ok(Vec::new()),
        Some(elements) => elements
            .as_array()
            .context("`elem` is not a list")?
            .iter()
            .map(|element| {
                parse_element(element, set_timeout)
                    .with_context(|| format!("unknown element {element}"))
            })
            .collect(),
    }
}

fn seconds(value: Option<&Value>) -> Option<Duration> {
    value?.as_u64().map(Duration::from_secs)
}

fn parse_element(element: &Value, set_timeout: Option<Duration>) -> Option<LiveRange> {
    let range = parse_range(element)?;
    let wrapped = element.get("elem");
    Some(LiveRange {
        timeout: seconds(wrapped.and_then(|e| e.get("timeout"))).or(set_timeout),
        expires_in: seconds(wrapped.and_then(|e| e.get("expires"))),
        ..range
    })
}

fn parse_range(element: &Value) -> Option<LiveRange> {
    // Elements with a timeout are wrapped: {"elem": {"val": .., "expires": ..}}.
    let value = match element.get("elem") {
        Some(wrapped) => wrapped.get("val")?,
        None => element,
    };
    let address = |v: &Value| v.as_str()?.parse::<IpAddr>().ok();
    if let Some(prefix) = value.get("prefix") {
        let len = u8::try_from(prefix.get("len")?.as_u64()?).ok()?;
        let network = IpNetwork::new(address(prefix.get("addr")?)?, len).ok()?;
        return Some(LiveRange::between(network.network(), network.broadcast()));
    }
    if let Some(range) = value.get("range") {
        return Some(LiveRange::between(
            address(range.get(0)?)?,
            address(range.get(1)?)?,
        ));
    }
    address(value).map(LiveRange::host)
}

/// Reads `pipe` on its own thread, so that a full pipe can't block `nft`.
fn read_in_background(
    pipe: impl Read + Send + 'static,
    limit: u64,
) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut buf = String::new();
        let _ = pipe.take(limit).read_to_string(&mut buf);
        buf
    })
}

/// Runs `cmd`, killing it and erroring out if it hasn't exited within
/// `timeout` — `nft` can stall on netlink lock contention, and without
/// this a stuck call would hang the ban/sweep loop indefinitely. Returns the
/// exit status, stdout and stderr.
fn run_with_timeout(
    cmd: &mut Command,
    timeout: Duration,
) -> Result<(std::process::ExitStatus, String, String)> {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().context("spawning nft")?;
    let stdout_handle = child
        .stdout
        .take()
        .map(|pipe| read_in_background(pipe, MAX_NFT_OUTPUT));
    let stderr_handle = child
        .stderr
        .take()
        .map(|pipe| read_in_background(pipe, 8192));
    let deadline = Instant::now() + timeout;

    loop {
        if let Some(status) = child.try_wait().context("waiting on nft")? {
            let stdout = stdout_handle
                .and_then(|h| h.join().ok())
                .unwrap_or_default();
            let stderr = stderr_handle
                .and_then(|h| h.join().ok())
                .unwrap_or_default();
            return Ok((status, stdout, stderr));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            for h in [stdout_handle, stderr_handle].into_iter().flatten() {
                let _ = h.join();
            }
            anyhow::bail!("nft did not exit within {timeout:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(test)]
mod tests {
    use super::{LiveRange, Nft, element, parse_set, unban_with};
    use std::cell::RefCell;
    use std::time::Duration;

    /// Output of nftables 1.1.6 after banning 198.51.100.0/24,
    /// 203.0.113.5/32 and 203.0.113.6/32 with auto-merge and a timeout.
    const LISTING: &str = r#"{"nftables": [{"metainfo": {"version": "1.1.6", "release_name": "Commodore Bullmoose #7", "json_schema_version": 1}}, {"set": {"family": "inet", "name": "b", "table": "filter", "type": "ipv4_addr", "handle": 1, "flags": ["interval", "timeout"], "timeout": 3600, "auto-merge": true, "elem": [{"elem": {"val": {"prefix": {"addr": "198.51.100.0", "len": 24}}, "expires": 3599}}, {"elem": {"val": {"range": ["203.0.113.5", "203.0.113.6"]}, "expires": 3599}}]}}]}"#;

    fn range(first: &str, last: &str) -> LiveRange {
        LiveRange::between(first.parse().unwrap(), last.parse().unwrap())
    }

    #[test]
    fn a_listed_ban_tells_its_age_and_remaining_time() {
        let live = parse_set(LISTING).unwrap();
        let shown: Vec<String> = live.iter().map(LiveRange::to_string).collect();
        assert_eq!(shown, ["198.51.100.0/24", "203.0.113.5-203.0.113.6"]);
        for ban in &live {
            assert_eq!(ban.age(), Some(Duration::from_secs(1)));
            assert_eq!(ban.expires_in(), Some(Duration::from_secs(3599)));
        }

        let own_timeout = LISTING.replace(r#""expires": 3599"#, r#""timeout": 60, "expires": 50"#);
        let live = parse_set(&own_timeout).unwrap();
        assert_eq!(live.first().unwrap().age(), Some(Duration::from_secs(10)));

        let permanent = r#"{"nftables": [{"set": {"elem": ["192.0.2.1"]}}]}"#;
        let ban = parse_set(permanent).unwrap().remove(0);
        assert_eq!((ban.age(), ban.expires_in()), (None, None));
        assert_eq!(ban.to_string(), "192.0.2.1");
    }

    #[test]
    fn a_range_is_split_into_exactly_its_networks() {
        let networks = |first, last| -> Vec<String> {
            let split = range(first, last).networks();
            split.iter().map(ToString::to_string).collect()
        };
        assert_eq!(
            networks("203.0.113.5", "203.0.113.8"),
            ["203.0.113.5/32", "203.0.113.6/31", "203.0.113.8/32"]
        );
        assert_eq!(networks("0.0.0.0", "255.255.255.255"), ["0.0.0.0/0"]);
        assert_eq!(networks("255.255.255.255", "255.255.255.255").len(), 1);
        assert_eq!(networks("0.0.0.1", "255.255.255.254").len(), 62);
        assert_eq!(
            networks("2001:db8:1:2::", "2001:db8:1:3:ffff:ffff:ffff:ffff"),
            ["2001:db8:1:2::/63"]
        );
        let all_v6 = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";
        assert_eq!(networks("::", all_v6), ["::/0"]);
        assert_eq!(networks("::1", all_v6).len(), 128);
        assert!(networks("203.0.113.8", "203.0.113.5").is_empty());
    }

    /// Unbans `target` in a set that starts as `before`, and becomes `after`
    /// once something is deleted. Returns the outcome and what was deleted.
    fn unban(
        target: &str,
        before: &str,
        after: &str,
    ) -> (anyhow::Result<Vec<LiveRange>>, Vec<String>) {
        let deleted = RefCell::new(Vec::new());
        let result = unban_with(
            &target.parse().unwrap(),
            || {
                let changed = !deleted.borrow().is_empty();
                parse_set(if changed { after } else { before })
            },
            |range| {
                deleted.borrow_mut().push(range.to_string());
                Ok(())
            },
        );
        (result, deleted.into_inner())
    }

    #[test]
    fn unban_removes_only_what_is_inside_the_target() {
        const EMPTY: &str = r#"{"nftables": [{"set": {"name": "b"}}]}"#;
        for (target, expected) in [
            ("203.0.113.5", vec!["203.0.113.5"]),
            ("198.51.100.0/24", vec!["198.51.100.0/24"]),
            ("203.0.113.0/24", vec!["203.0.113.5-203.0.113.6"]),
            (
                "0.0.0.0/0",
                vec!["198.51.100.0/24", "203.0.113.5-203.0.113.6"],
            ),
        ] {
            let (result, deleted) = unban(target, LISTING, EMPTY);
            assert_eq!(result.unwrap().len(), expected.len(), "{target}");
            assert_eq!(deleted, expected, "{target}");
        }
        for target in ["203.0.113.7", "::/0"] {
            let (result, deleted) = unban(target, LISTING, EMPTY);
            assert!(result.unwrap().is_empty() && deleted.is_empty(), "{target}");
        }
    }

    #[test]
    fn unban_fails_if_the_address_is_still_in_the_set() {
        let (result, deleted) = unban("203.0.113.5", LISTING, LISTING);
        assert_eq!(deleted, ["203.0.113.5"]);
        let message = result.unwrap_err().to_string();
        assert!(message.contains("203.0.113.5 is still banned"), "{message}");
    }

    #[test]
    fn parse_set_reads_what_nft_prints() {
        let live = parse_set(LISTING).unwrap();
        let banned = |cidr: &str| {
            let network = cidr.parse().unwrap();
            live.iter().any(|range| range.covers(&network))
        };
        assert!(banned("198.51.100.0/24") && banned("198.51.100.9/32"));
        assert!(banned("203.0.113.5/32") && banned("203.0.113.6/32"));
        assert!(!banned("203.0.113.7/32") && !banned("203.0.113.4/30"));
        assert!(!banned("198.51.0.0/16") && !banned("::/0"));

        let plain = r#"{"nftables": [{"metainfo": {}}, {"set": {"elem": ["192.0.2.1", {"prefix": {"addr": "2001:db8:1:2::", "len": 64}}]}}]}"#;
        let live = parse_set(plain).unwrap();
        assert!(
            live.iter()
                .any(|r| r.covers(&"192.0.2.1/32".parse().unwrap()))
        );
        assert!(
            live.iter()
                .any(|r| r.covers(&"2001:db8:1:2::/64".parse().unwrap()))
        );

        let empty = r#"{"nftables": [{"metainfo": {}}, {"set": {"name": "b"}}]}"#;
        assert!(parse_set(empty).unwrap().is_empty());
        for bad in [
            "",
            "{}",
            r#"{"nftables": [{"set": {"elem": [{"concat": []}]}}]}"#,
        ] {
            assert!(parse_set(bad).is_err(), "{bad}");
        }
    }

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
