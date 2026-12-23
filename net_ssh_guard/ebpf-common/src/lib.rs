//! Shared ABI types and `#![no_std]` XDP packet-filter logic for
//! `net_ssh_guard`'s Aya eBPF program.
//!
//! Keeping the parser and policy logic here behind [`PacketReader`] and
//! [`MapOps`] lets the kernel crate stay a thin wrapper while the packet
//! filter itself compiles with `unsafe_code = "forbid"` and is tested
//! directly on every platform.

#![no_std]
#![warn(missing_docs)]

/// Maximum number of TCP destination ports stored in [`GuardConfig`].
pub const MAX_MONITORED_PORTS: usize = 16;
/// Default SSH destination port when [`GuardConfig`] is absent or empty.
pub const DEFAULT_SSH_PORT: u16 = 22;
/// Default IPv6 prefix length used for counting and subnet bans.
pub const DEFAULT_IPV6_PREFIX: u8 = 64;
/// Default sliding window in nanoseconds (10 seconds).
pub const DEFAULT_WINDOW_NS: u64 = 10_000_000_000;
/// Maximum number of IPv6 extension headers walked before passing.
pub const MAX_IPV6_EXT_HEADERS: usize = 6;

/// XDP verdict that drops the packet (`XDP_DROP`).
pub const XDP_DROP: u32 = 1;
/// XDP verdict that passes the packet to the network stack (`XDP_PASS`).
pub const XDP_PASS: u32 = 2;

const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86DD;
const ETH_P_8021Q: u16 = 0x8100;
const ETH_P_8021AD: u16 = 0x88A8;

const IPPROTO_TCP: u8 = 6;

const EXT_HOP_BY_HOP: u8 = 0;
const EXT_ROUTING: u8 = 43;
const EXT_FRAGMENT: u8 = 44;
const EXT_AUTH: u8 = 51;
const EXT_DEST_OPTIONS: u8 = 60;

const TCP_HEADER_LEN: usize = 20;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_ACK: u8 = 0x10;

/// An IPv6 address, or an IPv4 address stored in IPv4-mapped IPv6 form
/// (`::ffff:a.b.c.d`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IpKey {
    /// Raw network-byte-order address octets.
    pub addr: [u8; 16],
}

impl IpKey {
    /// Constructs an IPv4-mapped key from a 4-byte IPv4 address.
    #[inline(always)]
    pub const fn from_ipv4_octets(octets: [u8; 4]) -> Self {
        Self {
            addr: [
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, octets[0], octets[1], octets[2],
                octets[3],
            ],
        }
    }

    /// Returns `true` if this key is an IPv4-mapped IPv6 address.
    #[inline(always)]
    pub fn is_ipv4_mapped(&self) -> bool {
        self.addr
            .get(..10)
            .is_some_and(|prefix| prefix.iter().all(|&b| b == 0))
            && self.addr.get(10) == Some(&0xff)
            && self.addr.get(11) == Some(&0xff)
    }

    /// Clears every bit after the first `prefix` bits.
    #[inline(always)]
    pub fn mask(&mut self, prefix: u8) {
        for (i, byte) in self.addr.iter_mut().enumerate() {
            let keep = i32::from(prefix) - (i as i32) * 8;
            if keep <= 0 {
                *byte = 0;
            } else if keep < 8 {
                let shift = (8 - keep) as u32;
                *byte &= 0xffu8.wrapping_shl(shift);
            }
        }
    }
}

/// Per-source SYN counter stored in `IP_MAP`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttemptInfo {
    /// Observed SYN count inside the current window.
    pub count: u64,
    /// Monotonic kernel timestamp (`bpf_ktime_get_ns`) of the last update.
    pub last_seen_ns: u64,
}

impl AttemptInfo {
    /// Serializes to native-endian bytes matching the `#[repr(C)]` layout.
    #[inline(always)]
    pub fn to_ne_bytes(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        let count_bytes = self.count.to_ne_bytes();
        let ts_bytes = self.last_seen_ns.to_ne_bytes();
        if let Some(dst) = out.get_mut(..8) {
            dst.copy_from_slice(&count_bytes);
        }
        if let Some(dst) = out.get_mut(8..16) {
            dst.copy_from_slice(&ts_bytes);
        }
        out
    }

    /// Deserializes from native-endian bytes matching the `#[repr(C)]` layout.
    #[inline(always)]
    pub fn from_ne_bytes(bytes: [u8; 16]) -> Option<Self> {
        let count = u64::from_ne_bytes(bytes.get(..8)?.try_into().ok()?);
        let last_seen_ns = u64::from_ne_bytes(bytes.get(8..16)?.try_into().ok()?);
        Some(Self {
            count,
            last_seen_ns,
        })
    }
}

/// Runtime configuration stored at index 0 of `CONFIG_MAP`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuardConfig {
    /// Rolling SYN-counting window in nanoseconds.
    pub window_ns: u64,
    /// Monitored TCP destination ports in host byte order.
    pub ports: [u16; MAX_MONITORED_PORTS],
    /// Number of valid entries in `ports`.
    pub port_count: u8,
    /// IPv6 prefix length used for counting; `0` means [`DEFAULT_IPV6_PREFIX`].
    pub ipv6_prefix: u8,
    /// Reserved padding to keep the struct 8-byte aligned and 48 bytes wide.
    pub reserved: [u8; 6],
}

impl GuardConfig {
    /// Serializes to native-endian bytes matching the `#[repr(C)]` layout.
    #[inline(always)]
    pub fn to_ne_bytes(&self) -> [u8; 48] {
        let mut out = [0u8; 48];
        if let Some(dst) = out.get_mut(..8) {
            dst.copy_from_slice(&self.window_ns.to_ne_bytes());
        }
        for (i, port) in self.ports.iter().enumerate() {
            let start = 8 + i * 2;
            if let Some(dst) = out.get_mut(start..start + 2) {
                dst.copy_from_slice(&port.to_ne_bytes());
            }
        }
        if let Some(dst) = out.get_mut(40) {
            *dst = self.port_count;
        }
        if let Some(dst) = out.get_mut(41) {
            *dst = self.ipv6_prefix;
        }
        if let Some(dst) = out.get_mut(42..48) {
            dst.copy_from_slice(&self.reserved);
        }
        out
    }

    /// Returns `true` if `dest_port` (host byte order) is monitored.
    #[inline(always)]
    pub fn monitored_port(&self, dest_port: u16) -> bool {
        if self.port_count == 0 {
            return dest_port == DEFAULT_SSH_PORT;
        }
        for (i, &port) in self.ports.iter().enumerate() {
            if i >= usize::from(self.port_count) {
                break;
            }
            if dest_port == port {
                return true;
            }
        }
        false
    }
}

const _: () = assert!(core::mem::size_of::<IpKey>() == 16);
const _: () = assert!(core::mem::align_of::<IpKey>() == 1);
const _: () = assert!(core::mem::size_of::<AttemptInfo>() == 16);
const _: () = assert!(core::mem::align_of::<AttemptInfo>() == 8);
const _: () = assert!(core::mem::size_of::<GuardConfig>() == 48);
const _: () = assert!(core::mem::align_of::<GuardConfig>() == 8);

/// Bounds-checked reader over a raw packet buffer.
///
/// Where the offset depends on packet contents, read a header with one call.
/// The kernel verifier does not accept a check of one such offset as proof for
/// a read at another, and the compiler drops the second check as redundant.
pub trait PacketReader {
    /// Reads one byte at `offset`, returning `None` if out of bounds.
    fn read_u8(&self, offset: usize) -> Option<u8>;
    /// Reads a big-endian `u16` at `offset`, returning `None` if out of bounds.
    fn read_be16(&self, offset: usize) -> Option<u16>;
    /// Reads `N` bytes starting at `offset`, returning `None` if out of bounds.
    fn read_bytes<const N: usize>(&self, offset: usize) -> Option<[u8; N]>;
}

/// Map and clock operations required by [`filter_packet`].
pub trait MapOps {
    /// Reads the active [`GuardConfig`], if configured.
    fn config(&self) -> Option<GuardConfig>;
    /// Returns `true` if `(key, prefix)` is currently in the ban map.
    fn is_banned(&self, key: &IpKey, prefix: u8) -> bool;
    /// Current monotonic timestamp in nanoseconds.
    fn now_ns(&self) -> u64;
    /// Records one initial SYN attempt for `key`.
    fn record_syn(&mut self, key: &IpKey, now_ns: u64, window_ns: u64);
}

/// Runs the SSH XDP filter on `pkt` using `maps`, returning [`XDP_PASS`] or
/// [`XDP_DROP`].
#[inline(always)]
pub fn filter_packet(pkt: &impl PacketReader, maps: &mut impl MapOps) -> u32 {
    let Some((proto, net_off)) = parse_ethernet(pkt) else {
        return XDP_PASS;
    };

    let parsed = match proto {
        ETH_P_IP => parse_ipv4(pkt, net_off),
        ETH_P_IPV6 => parse_ipv6(pkt, net_off),
        _ => return XDP_PASS,
    };

    let Some((mut key, tcp_off)) = parsed else {
        return XDP_PASS;
    };

    let Some(tcp) = pkt.read_bytes::<TCP_HEADER_LEN>(tcp_off) else {
        return XDP_PASS;
    };
    let dest_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    let flags = tcp[13];

    let cfg = maps.config();
    if !is_monitored_port(cfg.as_ref(), dest_port) {
        return XDP_PASS;
    }

    if maps.is_banned(&key, 128) {
        return XDP_DROP;
    }

    if proto == ETH_P_IPV6 {
        let prefix = cfg
            .as_ref()
            .filter(|c| c.ipv6_prefix > 0)
            .map_or(DEFAULT_IPV6_PREFIX, |c| c.ipv6_prefix);
        key.mask(prefix);
        if maps.is_banned(&key, prefix) {
            return XDP_DROP;
        }
    }

    if (flags & TCP_FLAG_SYN) == 0 || (flags & TCP_FLAG_ACK) != 0 {
        return XDP_PASS;
    }

    let now = maps.now_ns();
    let window_ns = cfg
        .as_ref()
        .filter(|c| c.window_ns > 0)
        .map_or(DEFAULT_WINDOW_NS, |c| c.window_ns);
    maps.record_syn(&key, now, window_ns);

    XDP_PASS
}

#[inline(always)]
fn is_monitored_port(cfg: Option<&GuardConfig>, dest_port: u16) -> bool {
    match cfg {
        Some(cfg) => cfg.monitored_port(dest_port),
        None => dest_port == DEFAULT_SSH_PORT,
    }
}

#[inline(always)]
fn parse_ethernet(pkt: &impl PacketReader) -> Option<(u16, usize)> {
    let mut proto = pkt.read_be16(12)?;
    let mut cursor: usize = 14;

    for _ in 0..2 {
        if proto == ETH_P_8021Q || proto == ETH_P_8021AD {
            proto = pkt.read_be16(cursor.checked_add(2)?)?;
            cursor = cursor.checked_add(4)?;
        }
    }

    Some((proto, cursor))
}

#[inline(always)]
fn parse_ipv4(pkt: &impl PacketReader, offset: usize) -> Option<(IpKey, usize)> {
    // Ensure a full 20-byte IPv4 header is present.
    pkt.read_u8(offset.checked_add(19)?)?;

    let ihl = pkt.read_u8(offset)? & 0x0f;
    if ihl < 5 {
        return None;
    }

    let frag_off = pkt.read_be16(offset.checked_add(6)?)?;
    if (frag_off & 0x1fff) != 0 {
        return None;
    }

    if pkt.read_u8(offset.checked_add(9)?)? != IPPROTO_TCP {
        return None;
    }

    let saddr: [u8; 4] = pkt.read_bytes(offset.checked_add(12)?)?;
    let tcp_off = offset.checked_add(usize::from(ihl) * 4)?;
    Some((IpKey::from_ipv4_octets(saddr), tcp_off))
}

#[inline(always)]
fn parse_ipv6(pkt: &impl PacketReader, offset: usize) -> Option<(IpKey, usize)> {
    // Ensure a full 40-byte IPv6 header is present.
    pkt.read_u8(offset.checked_add(39)?)?;

    if (pkt.read_u8(offset)? >> 4) != 6 {
        return None;
    }

    let mut next = pkt.read_u8(offset.checked_add(6)?)?;
    let mut cursor = offset.checked_add(40)?;

    for _ in 0..MAX_IPV6_EXT_HEADERS {
        if !is_ipv6_ext_header(next) {
            break;
        }
        // Every extension header is at least 8 bytes long.
        let header: [u8; 8] = pkt.read_bytes(cursor)?;

        let len = if next == EXT_FRAGMENT {
            let frag_field = u16::from_be_bytes([header[2], header[3]]);
            if (frag_field & 0xfff8) != 0 {
                return None;
            }
            8usize
        } else {
            let units = usize::from(header[1]);
            if next == EXT_AUTH {
                (units + 2) * 4
            } else {
                (units + 1) * 8
            }
        };

        next = header[0];
        cursor = cursor.checked_add(len)?;
    }

    if next != IPPROTO_TCP {
        return None;
    }

    let addr: [u8; 16] = pkt.read_bytes(offset.checked_add(8)?)?;
    let key = IpKey { addr };
    if key.is_ipv4_mapped() {
        return None;
    }

    Some((key, cursor))
}

#[inline(always)]
const fn is_ipv6_ext_header(next: u8) -> bool {
    matches!(
        next,
        EXT_HOP_BY_HOP | EXT_ROUTING | EXT_FRAGMENT | EXT_AUTH | EXT_DEST_OPTIONS
    )
}
