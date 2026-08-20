//! Loads and drives the ssh_monitor.bpf.c XDP program via libbpf-rs: attaches
//! it to a network interface, pushes port/window config into config_map,
//! polls ip_map for attempt counts, and can push manual bans into banned_map.
//!
//! Zero hand-written `unsafe`. libbpf-rs's map API works over raw &[u8]
//! key/value slices, so every struct below is packed/unpacked by hand with
//! slice indexing and to/from_ne_bytes, matching ssh_monitor.bpf.c's C
//! structs exactly.
//!
//! XDP/eBPF is Linux-only, so the real implementation (`linux` module) only
//! compiles there; `other` stands in elsewhere with the same
//! `SshGuardBpf::load_and_attach` entry point, failing at runtime instead of
//! at compile time.

#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(not(target_os = "linux"))]
pub use other::*;

#[cfg(target_os = "linux")]
mod linux {
    // The generated skeleton (opening/loading/attaching the compiled
    // ssh_monitor.bpf.c object, reading raw pointers out of the libbpf C
    // library) is unavoidably `unsafe`, and out of our hands to rewrite
    // since it's regenerated on every build — see bpf-sys/Cargo.toml for
    // why that lives in its own crate instead of `unsafe_code` ever
    // needing an exception here.
    use net_ssh_guard_bpf_sys::*;

    use anyhow::{Context, Result, bail};
    use libbpf_rs::{
        MapCore, MapFlags,
        skel::{OpenSkel, SkelBuilder},
    };
    use nix::net::if_::if_nametoindex;
    use std::net::Ipv4Addr;
    use std::time::Duration;

    // `pub(crate)` (rather than private) so config.rs's MAX_XDP_PORTS can
    // assert equality with this at compile time instead of the two
    // constants only being kept in sync by comment convention.
    pub(crate) const MAX_MONITORED_PORTS: usize = 16; // must match MAX_MONITORED_PORTS in ssh_monitor.bpf.c

    /// Mirrors `struct ip_key` in ssh_monitor.bpf.c: an IPv4 address stored
    /// in IPv4-mapped-IPv6 form (bytes 10-11 = 0xff, 0xff; bytes 12-15 =
    /// the address). 16 bytes total, matching `__u8 addr[16]`.
    fn ip_key_bytes(ip: Ipv4Addr) -> [u8; 16] {
        let mut key = [0u8; 16];
        key[10] = 0xff;
        key[11] = 0xff;
        key[12..16].copy_from_slice(&ip.octets());
        key
    }

    fn ip_from_key_bytes(bytes: &[u8]) -> Option<Ipv4Addr> {
        let bytes: &[u8; 16] = bytes.try_into().ok()?;
        if bytes[10] != 0xff || bytes[11] != 0xff {
            return None; // not our IPv4-mapped form (or a malformed/foreign key)
        }
        Some(Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]))
    }

    /// One connection-attempt count as read back from the kernel.
    #[derive(Debug, Clone, Copy)]
    pub struct AttemptInfo {
        /// Offending source address.
        pub source: Ipv4Addr,
        /// SYN count observed for this source.
        pub count: u64,
        /// Time since boot this entry was last updated, per `bpf_ktime_get_ns()`.
        pub last_seen: Duration,
    }

    /// Mirrors `struct attempt_info { __u64 count; __u64 last_seen_ns; }` —
    /// 16 bytes, two little-endian u64s back to back, no padding.
    fn decode_attempt_info(bytes: &[u8]) -> Option<(u64, u64)> {
        let bytes: &[u8; 16] = bytes.try_into().ok()?;
        let count = u64::from_ne_bytes(bytes[0..8].try_into().ok()?);
        let last_seen_ns = u64::from_ne_bytes(bytes[8..16].try_into().ok()?);
        Some((count, last_seen_ns))
    }

    /// Runtime configuration pushed into config_map. `ports` empty falls
    /// back to the compiled-in DEFAULT_SSH_PORT in the C code. Whether to
    /// ban on the resulting counts is decided in Rust (see `guard.rs`'s
    /// use of `poll_attempts`), not by the kernel program.
    pub struct GuardSettings {
        /// TCP destination ports to monitor.
        pub ports: Vec<u16>,
        /// Sliding window the SYN counter is measured over.
        pub window: Duration,
    }

    /// Mirrors `struct guard_config`: 8-byte `window_ns`, 32-byte `ports`,
    /// 1-byte `port_count`, 7-byte `reserved`; 48 bytes total (statically
    /// asserted C-side).
    fn encode_guard_config(settings: &GuardSettings) -> Result<Vec<u8>> {
        if settings.ports.len() > MAX_MONITORED_PORTS {
            bail!(
                "only {MAX_MONITORED_PORTS} ports fit in guard_config; got {}",
                settings.ports.len()
            );
        }

        let window_ns = u64::try_from(settings.window.as_nanos()).map_err(|_| {
            anyhow::anyhow!("xdp window {:?} overflows u64 nanoseconds", settings.window)
        })?;

        let mut buf = Vec::with_capacity(48);

        buf.extend_from_slice(&window_ns.to_ne_bytes());

        let mut ports = [0u16; MAX_MONITORED_PORTS];
        ports
            .get_mut(..settings.ports.len())
            .expect("checked against MAX_MONITORED_PORTS above")
            .copy_from_slice(&settings.ports);

        for port in ports {
            buf.extend_from_slice(&port.to_ne_bytes());
        }

        buf.push(settings.ports.len() as u8);

        // reserved[7]
        buf.extend_from_slice(&[0u8; 7]);

        debug_assert_eq!(buf.len(), 48);

        Ok(buf)
    }

    /// Array map key is a plain u32 index; config_map has one entry at 0.
    fn u32_key_bytes(index: u32) -> [u8; 4] {
        index.to_ne_bytes()
    }

    /// A loaded and XDP-attached `ssh_monitor.bpf.c`, ready to be
    /// configured and polled. Detaches on drop.
    pub struct SshGuardBpf<'obj> {
        skel: SshMonitorSkel<'obj>,
        _link: libbpf_rs::Link,
    }

    impl SshGuardBpf<'static> {
        /// Loads `object_path` (the output of compiling ssh_monitor.bpf.c)
        /// and attaches its XDP program to `interface` (e.g. "eth0").
        /// Requires root / CAP_BPF and CAP_NET_ADMIN.
        ///
        /// The skeleton's `open_object` is deliberately leaked (rather than
        /// stored in `Self`) so the returned handle is self-contained with
        /// a `'static` lifetime — libbpf-rs otherwise ties the skeleton's
        /// lifetime to wherever the caller happens to keep that value.
        pub fn load_and_attach(interface: &str) -> Result<Self> {
            let ifindex = if_nametoindex(interface)
                .with_context(|| format!("resolving interface '{interface}'"))?;

            let open_object = Box::leak(Box::new(std::mem::MaybeUninit::uninit()));

            let open_skel = SshMonitorSkelBuilder::default()
                .open(open_object)
                .context("opening BPF skeleton")?;

            let skel = open_skel.load().context("loading BPF program")?;

            let link = skel
                .progs
                .xdp_ssh_filter
                .attach_xdp(ifindex as i32)
                .context("attaching XDP program")?;

            Ok(Self { skel, _link: link })
        }
    }

    impl<'obj> SshGuardBpf<'obj> {
        /// Pushes port/window config into config_map. Safe to
        /// call repeatedly (e.g. on config file reload) — takes effect on
        /// the very next packet, no reattach needed.
        pub fn apply_settings(&mut self, settings: &GuardSettings) -> Result<()> {
            let value = encode_guard_config(settings)?;
            let map = &mut self.skel.maps.config_map;
            map.update(&u32_key_bytes(0), &value, MapFlags::ANY)
                .context("writing guard config")?;
            Ok(())
        }

        /// Manually bans an IP — for signals other than the in-kernel
        /// SYN-flood counter, e.g. parser.rs matching repeated auth
        /// failures in sshd's own logs.
        pub fn ban_ip(&mut self, ip: Ipv4Addr) -> Result<()> {
            let map = &mut self.skel.maps.banned_map;
            map.update(&ip_key_bytes(ip), &[1u8], MapFlags::ANY)
                .context("writing ban")?;
            Ok(())
        }

        /// Reverses [`SshGuardBpf::ban_ip`]: clears the ban and resets the
        /// SYN counter so the source isn't immediately re-banned.
        pub fn unban_ip(&mut self, ip: Ipv4Addr) -> Result<()> {
            let key = ip_key_bytes(ip);

            // `banned_map` is LRU — an entry can already be gone from kernel
            // eviction pressure by the time this runs. That's not a failure.
            match self.skel.maps.banned_map.delete(&key) {
                Ok(()) => {}
                Err(err) if err.kind() == libbpf_rs::ErrorKind::NotFound => {}
                Err(err) => return Err(err).context("removing ban"),
            }

            // Otherwise the SYN counter stays frozen at/above threshold
            // across the ban, and the first post-unban SYN re-crosses the
            // threshold and re-bans immediately.
            match self.skel.maps.ip_map.delete(&key) {
                Ok(()) => {}
                Err(err) if err.kind() == libbpf_rs::ErrorKind::NotFound => {}
                Err(err) => return Err(err).context("clearing SYN counter"),
            }

            Ok(())
        }

        /// Whether `ip` currently has an entry in `banned_map`.
        pub fn is_banned(&mut self, ip: Ipv4Addr) -> Result<bool> {
            let map = &mut self.skel.maps.banned_map;

            Ok(map.lookup(&ip_key_bytes(ip), MapFlags::ANY)?.is_some())
        }

        /// Snapshots every source IP currently tracked in ip_map. Polled by
        /// `guard::run` to drive userspace SYN-flood auto-ban decisions.
        pub fn poll_attempts(&self) -> Result<Vec<AttemptInfo>> {
            let map = &self.skel.maps.ip_map;

            let mut out = Vec::new();
            for key in map.keys() {
                let Some(source) = ip_from_key_bytes(&key) else {
                    continue;
                };

                let Some(value) = map.lookup(&key, MapFlags::ANY)? else {
                    continue;
                };

                let Some((count, last_seen_ns)) = decode_attempt_info(&value) else {
                    continue;
                };

                out.push(AttemptInfo {
                    source,
                    count,
                    last_seen: Duration::from_nanos(last_seen_ns),
                });
            }
            Ok(out)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn ip_key_roundtrips() {
            let ip: Ipv4Addr = "203.0.113.7".parse().unwrap();
            let bytes = ip_key_bytes(ip);
            assert_eq!(ip_from_key_bytes(&bytes), Some(ip));
        }

        #[test]
        fn attempt_info_roundtrips() {
            let mut buf = Vec::new();
            buf.extend_from_slice(&42u64.to_ne_bytes());
            buf.extend_from_slice(&999u64.to_ne_bytes());
            assert_eq!(decode_attempt_info(&buf), Some((42, 999)));
        }

        #[test]
        fn guard_config_rejects_too_many_ports() {
            let settings = GuardSettings {
                ports: vec![0; MAX_MONITORED_PORTS + 1],
                window: Duration::from_secs(10),
            };
            assert!(encode_guard_config(&settings).is_err());
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod other {
    use anyhow::{Result, bail};
    use std::time::Duration;

    /// Mirrors the real, Linux-only `GuardSettings` so guard.rs can build
    /// and pass one unconditionally on every platform.
    pub struct GuardSettings {
        /// TCP destination ports to monitor.
        pub ports: Vec<u16>,
        /// Sliding window the SYN counter is measured over.
        pub window: Duration,
    }

    /// One connection-attempt count, mirroring the real, Linux-only type.
    pub struct AttemptInfo {
        /// Offending source address.
        pub source: std::net::Ipv4Addr,
        /// SYN count observed for this source.
        pub count: u64,
        /// Time since boot this entry was last updated.
        pub last_seen: Duration,
    }

    /// Stands in for the real, Linux-only `SshGuardBpf` so guard.rs can
    /// call `load_and_attach` unconditionally; every platform this
    /// crate might be built on that isn't Linux gets a clear error
    /// here instead of a missing-symbol compile failure. Carries the
    /// same `'obj` lifetime parameter as the real type purely so
    /// `guard.rs` can name `SshGuardBpf<'static>` identically on every
    /// platform.
    pub struct SshGuardBpf<'obj>(std::marker::PhantomData<&'obj ()>);

    impl SshGuardBpf<'static> {
        /// Always fails on this platform — no in-kernel XDP/eBPF support exists here.
        pub fn load_and_attach(_interface: &str) -> Result<Self> {
            bail!(
                "eBPF/XDP SSH guard enforcement requires Linux (libbpf/XDP); \
                 this platform has no equivalent"
            )
        }
    }

    impl<'obj> SshGuardBpf<'obj> {
        // `load_and_attach` always fails on this platform, so no
        // `SshGuardBpf` value can ever exist to call these on — they
        // exist purely so guard.rs's ban/unban/apply_settings/poll_attempts
        // calls (guarded by the `Option<SshGuardBpf>` `load_and_attach`
        // produced) type-check identically on every platform instead of
        // needing a `#[cfg(target_os = "linux")]` at every call site.
        /// Unreachable: no `SshGuardBpf` value exists on this platform to call this on.
        pub fn apply_settings(&mut self, _settings: &GuardSettings) -> Result<()> {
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
