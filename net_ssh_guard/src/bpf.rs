//! Loads and drives the `net_ssh_guard_ebpf` XDP program via Aya: attaches
//! it to a network interface, pushes port/window config into `CONFIG_MAP`,
//! polls `IP_MAP` for attempt counts, and pushes manual bans into `BANNED_MAP`.
//!
//! Zero `unsafe`: Aya's typed map API accepts `[u8; 16]`, `[u8; 48]`, and `u8`
//! directly (all implement `aya::Pod`), while `net_ssh_guard_ebpf_common`
//! provides the ABI-verified structs and serialization helpers.
//!
//! XDP/eBPF is Linux-only, so the real implementation (`linux` module) only
//! compiles there; `other` stands in elsewhere with the same
//! `SshGuardBpf::load_and_attach` entry point, failing at runtime instead of
//! at compile time.

#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(not(target_os = "linux"))]
pub use other::*;

use ipnetwork::IpNetwork;
use std::time::Duration;

/// Connection attempts of one source as counted in the kernel, see
/// [`SshGuardBpf::poll_sources`].
#[derive(Debug, Clone, Copy)]
pub struct SourceAttempts {
    /// An IPv4 address (`/32`), or the IPv6 network that is counted as one.
    pub source: IpNetwork,
    /// SYN count observed for this source.
    pub count: u64,
    /// Time since boot this entry was last updated, per `bpf_ktime_get_ns()`.
    pub last_seen: Duration,
}

/// Runtime configuration pushed into `CONFIG_MAP`. `ports` empty falls back to
/// `DEFAULT_SSH_PORT` in `net_ssh_guard_ebpf_common`. Whether to ban on the
/// resulting counts is decided in userspace (see `guard.rs`), not in kernel.
pub struct GuardSettings {
    /// TCP destination ports to monitor.
    pub ports: Vec<u16>,
    /// Sliding window the SYN counter is measured over.
    pub window: Duration,
}

/// One connection-attempt count as read back from the kernel.
#[derive(Debug, Clone, Copy)]
pub struct AttemptInfo {
    /// Offending source address.
    pub source: std::net::Ipv4Addr,
    /// SYN count observed for this source.
    pub count: u64,
    /// Time since boot this entry was last updated, per `bpf_ktime_get_ns()`.
    pub last_seen: Duration,
}

#[cfg(any(target_os = "linux", test))]
mod codec {
    use super::GuardSettings;
    use anyhow::{Result, bail};
    use ipnetwork::{IpNetwork, Ipv6Network};
    use net_ssh_guard_ebpf_common::{
        AttemptInfo as RawAttemptInfo, GuardConfig, IpKey, MAX_MONITORED_PORTS,
    };
    use std::net::{IpAddr, Ipv6Addr};

    /// Mirrors `IpKey` in `net_ssh_guard_ebpf_common`: an IPv6 address, or an
    /// IPv4 one in IPv4-mapped-IPv6 form.
    pub(super) fn ip_key_bytes(ip: IpAddr) -> [u8; 16] {
        match ip {
            IpAddr::V4(ip) => IpKey::from_ipv4_octets(ip.octets()).addr,
            IpAddr::V6(ip) => ip.octets(),
        }
    }

    /// The source an `IP_MAP` key stands for, if IPv6 is counted by
    /// `ipv6_prefix`.
    pub(super) fn source_from_key_bytes(bytes: &[u8; 16], ipv6_prefix: u8) -> Option<IpNetwork> {
        match Ipv6Addr::from(*bytes).to_canonical() {
            ip @ IpAddr::V4(_) => Some(ip.into()),
            ip @ IpAddr::V6(_) => IpNetwork::new(ip, ipv6_prefix).ok(),
        }
    }

    /// The `BANNED_MAP` key and value for `network`: its base address, and its
    /// prefix length (128 for a single IPv4 address). `None` if the kernel
    /// program can't match it, as it only looks up single addresses and whole
    /// `ipv6_prefix` networks.
    pub(super) fn ban_entry(network: &IpNetwork, ipv6_prefix: u8) -> Option<([u8; 16], u8)> {
        let prefix = match network {
            IpNetwork::V4(v4) if v4.prefix() == 32 => 128,
            IpNetwork::V6(v6) if v6.prefix() == 128 || v6.prefix() == ipv6_prefix => v6.prefix(),
            _ => return None,
        };
        Some((ip_key_bytes(network.network()), prefix))
    }

    /// The `IP_MAP` key that attempts from `network` are counted under.
    pub(super) fn counter_key(network: &IpNetwork, ipv6_prefix: u8) -> [u8; 16] {
        let base = match network {
            IpNetwork::V6(v6) if v6.prefix() > ipv6_prefix => {
                Ipv6Network::new(v6.ip(), ipv6_prefix).map_or(v6.ip(), |net| net.network())
            }
            _ => return ip_key_bytes(network.network()),
        };
        ip_key_bytes(base.into())
    }

    /// Decodes a raw `AttemptInfo` value from `IP_MAP`.
    pub(super) fn decode_attempt_info(bytes: [u8; 16]) -> Option<(u64, u64)> {
        let info = RawAttemptInfo::from_ne_bytes(bytes)?;
        Some((info.count, info.last_seen_ns))
    }

    /// Encodes `settings` and `ipv6_prefix` into the 48-byte `GuardConfig` ABI.
    pub(super) fn encode_guard_config(
        settings: &GuardSettings,
        ipv6_prefix: u8,
    ) -> Result<[u8; 48]> {
        if !(1..=128).contains(&ipv6_prefix) {
            bail!("IPv6 prefix length must be 1-128, got {ipv6_prefix}");
        }
        if settings.ports.len() > MAX_MONITORED_PORTS {
            bail!(
                "only {MAX_MONITORED_PORTS} ports fit in guard_config; got {}",
                settings.ports.len()
            );
        }

        let window_ns = u64::try_from(settings.window.as_nanos()).map_err(|_| {
            anyhow::anyhow!("xdp window {:?} overflows u64 nanoseconds", settings.window)
        })?;

        let mut ports = [0u16; MAX_MONITORED_PORTS];
        if let Some(dst) = ports.get_mut(..settings.ports.len()) {
            dst.copy_from_slice(&settings.ports);
        }

        let cfg = GuardConfig {
            window_ns,
            ports,
            port_count: settings.ports.len() as u8,
            ipv6_prefix,
            reserved: [0u8; 6],
        };
        Ok(cfg.to_ne_bytes())
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::codec::{
        ban_entry, counter_key, decode_attempt_info, encode_guard_config, ip_key_bytes,
        source_from_key_bytes,
    };
    use super::{AttemptInfo, GuardSettings, SourceAttempts};
    use anyhow::{Context, Result};
    use aya::{
        Ebpf, include_bytes_aligned,
        maps::{Array, HashMap, MapError},
        programs::{Xdp, XdpMode},
    };
    use ipnetwork::IpNetwork;
    use net_ssh_guard_ebpf_common::DEFAULT_IPV6_PREFIX;
    use std::ffi::CString;
    use std::io::ErrorKind;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    fn is_not_found(err: &MapError) -> bool {
        match err {
            MapError::KeyNotFound | MapError::ElementNotFound => true,
            MapError::SyscallError(sys) => sys.io_error.kind() == ErrorKind::NotFound,
            _ => false,
        }
    }

    /// A loaded and XDP-attached `net_ssh_guard_ebpf` program, ready to be
    /// configured and polled. Detaches on drop.
    pub struct SshGuardBpf {
        ebpf: Ebpf,
        ipv6_prefix: u8,
    }

    impl SshGuardBpf {
        /// Loads the embedded Aya eBPF object and attaches its XDP program to
        /// `interface` (e.g. `"eth0"`). Requires root / `CAP_BPF` and
        /// `CAP_NET_ADMIN`.
        pub fn load_and_attach(interface: &str) -> Result<Self> {
            let iface = CString::new(interface)
                .with_context(|| format!("invalid interface name '{interface}'"))?;

            let mut ebpf = Ebpf::load(include_bytes_aligned!(concat!(
                env!("OUT_DIR"),
                "/net_ssh_guard_ebpf"
            )))
            .context("loading Aya eBPF object")?;

            let program: &mut Xdp = ebpf
                .program_mut("xdp_ssh_filter")
                .context("missing xdp_ssh_filter program in eBPF object")?
                .try_into()
                .context("xdp_ssh_filter is not an XDP program")?;

            program.load().context("loading XDP program")?;
            program
                .attach(iface.as_c_str(), XdpMode::Default)
                .or_else(|_| program.attach(iface.as_c_str(), XdpMode::Skb))
                .with_context(|| format!("attaching XDP program to '{interface}'"))?;

            Ok(Self {
                ebpf,
                ipv6_prefix: DEFAULT_IPV6_PREFIX,
            })
        }

        /// Pushes port/window config into `CONFIG_MAP`. Safe to call repeatedly
        /// (e.g. on config file reload) — takes effect on the very next packet,
        /// no reattach needed. IPv6 is counted by `/64`; see
        /// [`SshGuardBpf::apply_settings_with_ipv6_prefix`].
        pub fn apply_settings(&mut self, settings: &GuardSettings) -> Result<()> {
            self.apply_settings_with_ipv6_prefix(settings, DEFAULT_IPV6_PREFIX)
        }

        /// [`SshGuardBpf::apply_settings`], counting IPv6 sources by networks
        /// of `ipv6_prefix` bits. Earlier bans of networks of another size no
        /// longer match.
        pub fn apply_settings_with_ipv6_prefix(
            &mut self,
            settings: &GuardSettings,
            ipv6_prefix: u8,
        ) -> Result<()> {
            let value = encode_guard_config(settings, ipv6_prefix)?;
            let map = self
                .ebpf
                .map_mut("CONFIG_MAP")
                .context("missing CONFIG_MAP")?;
            let mut config: Array<_, [u8; 48]> =
                Array::try_from(map).context("opening CONFIG_MAP")?;
            config.set(0, &value, 0).context("writing guard config")?;
            self.ipv6_prefix = ipv6_prefix;
            Ok(())
        }

        /// [`SshGuardBpf::ban_network`] for one IPv4 address.
        pub fn ban_ip(&mut self, ip: Ipv4Addr) -> Result<()> {
            self.ban_network(&IpAddr::V4(ip).into())
        }

        /// Manually bans a source — for signals other than the in-kernel
        /// SYN-flood counter, e.g. `parser.rs` matching repeated auth failures
        /// in sshd's own logs. Fails unless `network` is a single address or an
        /// IPv6 network of the size that IPv6 is counted by.
        pub fn ban_network(&mut self, network: &IpNetwork) -> Result<()> {
            let (key, prefix) = ban_entry(network, self.ipv6_prefix)
                .with_context(|| format!("the eBPF program can't match {network}"))?;
            let map = self
                .ebpf
                .map_mut("BANNED_MAP")
                .context("missing BANNED_MAP")?;
            let mut banned: HashMap<_, [u8; 16], u8> =
                HashMap::try_from(map).context("opening BANNED_MAP")?;
            banned.insert(&key, &prefix, 0).context("writing ban")?;
            Ok(())
        }

        /// [`SshGuardBpf::unban_network`] for one IPv4 address.
        pub fn unban_ip(&mut self, ip: Ipv4Addr) -> Result<()> {
            self.unban_network(&IpAddr::V4(ip).into())
        }

        /// Reverses [`SshGuardBpf::ban_network`]: clears the ban and resets the
        /// SYN counter so the source isn't immediately re-banned.
        pub fn unban_network(&mut self, network: &IpNetwork) -> Result<()> {
            // `BANNED_MAP` is LRU; eviction may have already removed this entry
            // by the time this runs — not a failure.
            if let Some((key, _)) = ban_entry(network, self.ipv6_prefix) {
                let map = self
                    .ebpf
                    .map_mut("BANNED_MAP")
                    .context("missing BANNED_MAP")?;
                let mut banned: HashMap<_, [u8; 16], u8> =
                    HashMap::try_from(map).context("opening BANNED_MAP")?;
                match banned.remove(&key) {
                    Ok(()) => {}
                    Err(err) if is_not_found(&err) => {}
                    Err(err) => return Err(err).context("removing ban"),
                }
            }

            // Otherwise the SYN counter stays frozen at/above threshold, and
            // the first post-unban SYN re-crosses it and re-bans immediately.
            self.reset_attempts(network)
        }

        /// Resets the SYN counter of a source, leaving any ban in place.
        pub fn reset_attempts(&mut self, network: &IpNetwork) -> Result<()> {
            let key = counter_key(network, self.ipv6_prefix);
            let map = self.ebpf.map_mut("IP_MAP").context("missing IP_MAP")?;
            let mut counters: HashMap<_, [u8; 16], [u8; 16]> =
                HashMap::try_from(map).context("opening IP_MAP")?;
            match counters.remove(&key) {
                Ok(()) => Ok(()),
                Err(err) if is_not_found(&err) => Ok(()),
                Err(err) => Err(err).context("clearing SYN counter"),
            }
        }

        /// Whether `ip` currently has an entry in `BANNED_MAP`.
        pub fn is_banned(&mut self, ip: Ipv4Addr) -> Result<bool> {
            let map = self.ebpf.map("BANNED_MAP").context("missing BANNED_MAP")?;
            let banned: HashMap<_, [u8; 16], u8> =
                HashMap::try_from(map).context("opening BANNED_MAP")?;
            match banned.get(&ip_key_bytes(ip.into()), 0) {
                Ok(_) => Ok(true),
                Err(err) if is_not_found(&err) => Ok(false),
                Err(err) => Err(err).context("looking up ban"),
            }
        }

        /// The IPv4 part of [`SshGuardBpf::poll_sources`].
        pub fn poll_attempts(&self) -> Result<Vec<AttemptInfo>> {
            let sources = self.poll_sources()?;
            Ok(sources
                .into_iter()
                .filter_map(|info| match info.source {
                    IpNetwork::V4(source) => Some(AttemptInfo {
                        source: source.ip(),
                        count: info.count,
                        last_seen: info.last_seen,
                    }),
                    IpNetwork::V6(_) => None,
                })
                .collect())
        }

        /// Snapshots every source currently tracked in `IP_MAP`. Polled by
        /// `guard::run` to drive userspace SYN-flood auto-ban decisions.
        pub fn poll_sources(&self) -> Result<Vec<SourceAttempts>> {
            let map = self.ebpf.map("IP_MAP").context("missing IP_MAP")?;
            let counters: HashMap<_, [u8; 16], [u8; 16]> =
                HashMap::try_from(map).context("opening IP_MAP")?;

            let mut out = Vec::new();
            for entry in counters.iter() {
                let (key, value) = match entry {
                    Ok(pair) => pair,
                    Err(err) if is_not_found(&err) => continue,
                    Err(err) => return Err(err).context("reading IP_MAP entry"),
                };
                let Some(source) = source_from_key_bytes(&key, self.ipv6_prefix) else {
                    continue;
                };
                let Some((count, last_seen_ns)) = decode_attempt_info(value) else {
                    continue;
                };

                out.push(SourceAttempts {
                    source,
                    count,
                    last_seen: Duration::from_nanos(last_seen_ns),
                });
            }
            Ok(out)
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod other {
    use super::{AttemptInfo, GuardSettings, SourceAttempts};
    use anyhow::{Result, bail};
    use ipnetwork::IpNetwork;

    /// Stands in for the real, Linux-only `SshGuardBpf` so `guard.rs` can call
    /// `load_and_attach` unconditionally on any platform, getting a clear
    /// runtime error instead of a missing-symbol compile failure.
    pub struct SshGuardBpf(());

    impl SshGuardBpf {
        /// Always fails on this platform — no in-kernel XDP/eBPF support exists here.
        pub fn load_and_attach(_interface: &str) -> Result<Self> {
            bail!(
                "eBPF/XDP SSH guard enforcement requires Linux (Aya/XDP); \
                 this platform has no equivalent"
            )
        }

        /// Unreachable: no `SshGuardBpf` value exists on this platform to call this on.
        pub fn apply_settings(&mut self, _settings: &GuardSettings) -> Result<()> {
            unreachable!("no SshGuardBpf value exists on this platform")
        }

        /// Unreachable: no `SshGuardBpf` value exists on this platform to call this on.
        pub fn apply_settings_with_ipv6_prefix(
            &mut self,
            _settings: &GuardSettings,
            _ipv6_prefix: u8,
        ) -> Result<()> {
            unreachable!("no SshGuardBpf value exists on this platform")
        }

        /// Unreachable: no `SshGuardBpf` value exists on this platform to call this on.
        pub fn ban_network(&mut self, _network: &IpNetwork) -> Result<()> {
            unreachable!("no SshGuardBpf value exists on this platform")
        }

        /// Unreachable: no `SshGuardBpf` value exists on this platform to call this on.
        pub fn unban_network(&mut self, _network: &IpNetwork) -> Result<()> {
            unreachable!("no SshGuardBpf value exists on this platform")
        }

        /// Unreachable: no `SshGuardBpf` value exists on this platform to call this on.
        pub fn reset_attempts(&mut self, _network: &IpNetwork) -> Result<()> {
            unreachable!("no SshGuardBpf value exists on this platform")
        }

        /// Unreachable: no `SshGuardBpf` value exists on this platform to call this on.
        pub fn poll_sources(&self) -> Result<Vec<SourceAttempts>> {
            unreachable!("no SshGuardBpf value exists on this platform")
        }

        /// Unreachable: no `SshGuardBpf` value exists on this platform to call this on.
        pub fn ban_ip(&mut self, _ip: std::net::Ipv4Addr) -> Result<()> {
            unreachable!("no SshGuardBpf value exists on this platform")
        }

        /// Unreachable: no `SshGuardBpf` value exists on this platform to call this on.
        pub fn unban_ip(&mut self, _ip: std::net::Ipv4Addr) -> Result<()> {
            unreachable!("no SshGuardBpf value exists on this platform")
        }

        /// Unreachable: no `SshGuardBpf` value exists on this platform to call this on.
        pub fn poll_attempts(&self) -> Result<Vec<AttemptInfo>> {
            unreachable!("no SshGuardBpf value exists on this platform")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::GuardSettings;
    use super::codec::{
        ban_entry, counter_key, decode_attempt_info, encode_guard_config, source_from_key_bytes,
    };
    use ipnetwork::IpNetwork;
    use net_ssh_guard_ebpf_common::MAX_MONITORED_PORTS;
    use std::time::Duration;

    fn net(text: &str) -> IpNetwork {
        text.parse().unwrap()
    }

    #[test]
    fn counter_keys_roundtrip() {
        for source in ["203.0.113.7/32", "2001:db8:1:2::/64", "::/64"] {
            let key = counter_key(&net(source), 64);
            assert_eq!(source_from_key_bytes(&key, 64), Some(net(source)));
        }
        // A single banned address was counted with its whole network.
        assert_eq!(
            counter_key(&net("2001:db8:1:2::5/128"), 64),
            counter_key(&net("2001:db8:1:2::/64"), 64)
        );
    }

    #[test]
    fn only_what_the_kernel_program_looks_up_can_be_banned() {
        let prefix = |text: &str| ban_entry(&net(text), 64).map(|(_, prefix)| prefix);
        assert_eq!(prefix("203.0.113.7/32"), Some(128));
        assert_eq!(prefix("2001:db8::1/128"), Some(128));
        assert_eq!(prefix("2001:db8::/64"), Some(64));
        assert_eq!(prefix("203.0.113.0/24"), None);
        assert_eq!(prefix("2001:db8::/48"), None);
    }

    #[test]
    fn guard_config_holds_the_ipv6_prefix() {
        let settings = GuardSettings {
            ports: vec![22],
            window: Duration::from_secs(10),
        };
        let bytes = encode_guard_config(&settings, 56).unwrap();
        assert_eq!(bytes.get(40..), Some(&[1, 56, 0, 0, 0, 0, 0, 0][..]));
        assert!(encode_guard_config(&settings, 0).is_err());
        assert!(encode_guard_config(&settings, 129).is_err());
    }

    #[test]
    fn attempt_info_roundtrips() {
        let mut buf = [0u8; 16];
        buf[..8].copy_from_slice(&42u64.to_ne_bytes());
        buf[8..16].copy_from_slice(&999u64.to_ne_bytes());
        assert_eq!(decode_attempt_info(buf), Some((42, 999)));
    }

    #[test]
    fn guard_config_rejects_too_many_ports() {
        let settings = GuardSettings {
            ports: vec![0; MAX_MONITORED_PORTS + 1],
            window: Duration::from_secs(10),
        };
        assert!(encode_guard_config(&settings, 64).is_err());
    }
}
