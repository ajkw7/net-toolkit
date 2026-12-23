//! RFC 6282 IPv6 header compression (IPHC) and RFC 4944 fragmentation, over
//! an [`Ieee802154Radio`](crate::ieee802154::Ieee802154Radio).
//!
//! Address compression covers stateless (link-local, derived from the L2
//! address), stateful (RFC 6282 §3.1.2, [`AddressContext`], any prefix
//! length 0-128 bits per the RFC's own bit-merge rule, not just /64), and
//! multicast (RFC 6282 §3.2.3/§3.2.4, both stateless and context-based
//! unicast-prefix-based forms) addresses. Next-header compression
//! (LOWPAN_NHC) covers UDP (§4.3.3) and IPv6 Extension Headers (§4.2:
//! Hop-by-Hop Options, Routing, Fragment, Destination Options, Mobility —
//! not EID=7's nested IPv6 header, which chains to another LOWPAN_IPHC
//! header rather than LOWPAN_NHC and is a different, out-of-scope
//! mechanism). Full 128-bit inline address and plain inline next-header
//! are always available as a fallback, so [`compress`] never fails to
//! represent a valid header.

use std::collections::HashMap;
use std::net::Ipv6Addr;

use crate::error::CodecError;

/// A link-layer address, as referenced by RFC 6282 IPHC address elision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum L2Addr {
    /// A 64-bit extended (EUI-64-derived) IEEE 802.15.4 address.
    Extended([u8; 8]),
    /// A 16-bit short IEEE 802.15.4 address.
    Short([u8; 2]),
}

fn iid_from_l2(addr: &L2Addr) -> [u8; 8] {
    match addr {
        L2Addr::Extended(eui) => {
            let mut iid = *eui;
            iid[0] ^= 0x02; // flip the U/L bit, per RFC 2464/4291
            iid
        }
        L2Addr::Short(short) => [0x00, 0x00, 0x00, 0xff, 0xfe, 0x00, short[0], short[1]],
    }
}

fn link_local_from_l2(addr: &L2Addr) -> Ipv6Addr {
    let iid = iid_from_l2(addr);
    Ipv6Addr::new(
        0xfe80,
        0,
        0,
        0,
        u16::from_be_bytes([iid[0], iid[1]]),
        u16::from_be_bytes([iid[2], iid[3]]),
        u16::from_be_bytes([iid[4], iid[5]]),
        u16::from_be_bytes([iid[6], iid[7]]),
    )
}

/// The low 64 bits (interface identifier) of `addr`.
fn addr_iid(addr: &Ipv6Addr) -> [u8; 8] {
    addr.octets()
        .get(8..16)
        .and_then(|s| s.try_into().ok())
        .expect("Ipv6Addr::octets() always returns exactly 16 bytes, so 8..16 is in range")
}

/// If `iid` matches the 16-bit-short-address IID pattern
/// `0000:00ff:fe00:XXXX` — the same pattern [`iid_from_l2`]'s
/// `L2Addr::Short` arm produces — the `XXXX` short-address bits.
/// Checked structurally rather than by comparing against a specific
/// `L2Addr`, so SAM/DAM mode `10` still applies to a peer's address
/// this crate never derived itself.
fn short_iid_form(iid: [u8; 8]) -> Option<[u8; 2]> {
    if iid.get(0..6)? != [0x00, 0x00, 0x00, 0xff, 0xfe, 0x00] {
        return None;
    }
    iid.get(6..8)?.try_into().ok()
}

/// The inverse of [`short_iid_form`]: expands a 16-bit short-address
/// form back into the full 8-byte IID pattern.
fn iid_from_short_form(short: [u8; 2]) -> [u8; 8] {
    [0x00, 0x00, 0x00, 0xff, 0xfe, 0x00, short[0], short[1]]
}

/// An RFC 6282 §3.1.2 stateful-compression context: an IPv6 prefix
/// shared out-of-band (e.g. via RFC 6775 6LoWPAN-ND) that lets part of
/// an address be elided by reference instead of carried inline or
/// derived from the link-local prefix. `len` (0-128 bits) is not fixed
/// at 64: per §3.1.1's own reconstruction rule ("bits covered by context
/// information are always used... any [IID bits] not covered ... are
/// taken directly from the corresponding bits carried in-line ... any
/// remaining bits are zero"), a shorter context leaves the rest of the
/// network portion zero, and a longer one (past bit 64) also overrides
/// part of the interface identifier that would otherwise come from the
/// inline/derived bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddressContext {
    /// The context's prefix; only the top `len` bits matter.
    pub prefix: [u8; 16],
    /// How many bits of `prefix` apply (0-128; clamped if larger).
    pub len: u8,
}

impl AddressContext {
    fn matches(&self, addr: &Ipv6Addr) -> bool {
        bits_equal(&addr.octets(), &self.prefix, self.len)
    }
}

/// A byte mask covering the top `n` (0-8) bits.
fn mask_for_bits(n: usize) -> u8 {
    if n >= 8 { 0xFF } else { !(0xFFu8 >> n) }
}

fn bits_equal(a: &[u8; 16], b: &[u8; 16], len: u8) -> bool {
    let len = usize::from(len).min(128);
    for (i, (&av, &bv)) in a.iter().zip(b.iter()).enumerate() {
        let bit_start = i * 8;
        if bit_start >= len {
            break;
        }
        let mask = mask_for_bits((len - bit_start).min(8));
        if av & mask != bv & mask {
            return false;
        }
    }
    true
}

/// RFC 6282 §3.1.1's stateful-address reconstruction: `prefix`'s top
/// `len` bits (0-128, clamped) win; everywhere else, `iid`'s bits apply
/// within the low 64 bits of the address and zero elsewhere.
fn merged_address(prefix: &[u8; 16], len: u8, iid: [u8; 8]) -> Ipv6Addr {
    let len = usize::from(len).min(128);
    let mut out = [0u8; 16];
    for (i, (slot, &pbyte)) in out.iter_mut().zip(prefix.iter()).enumerate() {
        let bit_start = i * 8;
        let other = iid.get(i.wrapping_sub(8)).copied().unwrap_or(0);
        *slot = if bit_start >= len {
            other
        } else if bit_start + 8 <= len {
            pbyte
        } else {
            let mask = mask_for_bits(len - bit_start);
            (pbyte & mask) | (other & !mask)
        };
    }
    Ipv6Addr::from(out)
}

/// Up to 16 [`AddressContext`]s (RFC 6282 §3.1.2's 4-bit Context
/// Identifier), indexed by CID — shared out-of-band (e.g. via RFC 6775
/// 6LoWPAN-ND) between every node using stateful compression on one
/// link. The same table must be given to both [`compress`] and
/// [`decompress`] for context-based compression to round-trip: a CID's
/// meaning is purely local convention, not carried on the wire beyond
/// the raw 4-bit number. An empty table (`AddressContexts::new()`)
/// makes both functions behave exactly as if stateful compression
/// didn't exist — the pre-existing stateless-only behavior.
#[derive(Debug, Clone, Copy, Default)]
pub struct AddressContexts([Option<AddressContext>; 16]);

impl AddressContexts {
    /// An empty table — no stateful compression will be applied or accepted.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `context` under `cid`. RFC 6282's Context Identifier is
    /// 4 bits (0-15); a `cid` of 16 or more is silently ignored, since
    /// it isn't representable on the wire and this constructor has no
    /// error to report it through.
    pub fn set(&mut self, cid: u8, context: AddressContext) {
        if let Some(slot) = self.0.get_mut(usize::from(cid)) {
            *slot = Some(context);
        }
    }

    fn get(&self, cid: u8) -> Option<AddressContext> {
        self.0.get(usize::from(cid)).copied().flatten()
    }

    /// The longest-matching `(cid, context)` for `addr`, if any — lets
    /// [`compress`] pick a context automatically instead of the caller
    /// naming one explicitly per address.
    fn find(&self, addr: &Ipv6Addr) -> Option<(u8, AddressContext)> {
        self.0
            .iter()
            .enumerate()
            .filter_map(|(cid, slot)| {
                let ctx = (*slot)?;
                ctx.matches(addr).then_some((cid as u8, ctx))
            })
            .max_by_key(|(_, ctx)| ctx.len)
    }

    /// The context whose (length, network-prefix) pair matches `addr`'s
    /// RFC 3306/3956 Unicast-Prefix-based Multicast fields (byte 3 =
    /// prefix length, bytes 4..12 = network prefix) — RFC 6282 §3.2.4's
    /// stateful multicast form.
    fn find_multicast_prefix(&self, addr: &Ipv6Addr) -> Option<(u8, AddressContext)> {
        let o = addr.octets();
        // RFC 3306 / RFC 6282 §3.2.4: Unicast-Prefix-based Multicast requires P=1, T=1.
        if (o[1] & 0x30) != 0x30 {
            return None;
        }
        self.0.iter().enumerate().find_map(|(cid, slot)| {
            let ctx = (*slot)?;
            if ctx.len > 64 || o[3] != ctx.len {
                return None;
            }
            let masked = masked_prefix_8(&ctx.prefix, ctx.len);
            (o[4..12] == masked).then_some((cid as u8, ctx))
        })
    }
}

fn masked_prefix_8(prefix: &[u8; 16], len: u8) -> [u8; 8] {
    let bits = len.min(64);
    let [p0, p1, p2, p3, p4, p5, p6, p7, ..] = *prefix;
    let mut out = [p0, p1, p2, p3, p4, p5, p6, p7];
    let full_bytes = usize::from(bits / 8);
    let rem_bits = bits % 8;
    if full_bytes < 8 {
        if rem_bits == 0 {
            if let Some(tail) = out.get_mut(full_bytes..) {
                tail.fill(0);
            }
        } else {
            let mask = 0xFFu8 << (8 - rem_bits);
            if let Some(b) = out.get_mut(full_bytes) {
                *b &= mask;
            }
            if let Some(tail) = out.get_mut(full_bytes + 1..) {
                tail.fill(0);
            }
        }
    }
    out
}

/// An IPv6 header's compressible fields (RFC 6282 IPHC).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6Header {
    /// Traffic class (DSCP + ECN), 8 bits.
    pub traffic_class: u8,
    /// Flow label, 20 bits (only the low 20 bits are significant).
    pub flow_label: u32,
    /// Next Header value (e.g. 17 = UDP).
    pub next_header: u8,
    /// Hop limit (TTL).
    pub hop_limit: u8,
    /// Source IPv6 address.
    pub src: Ipv6Addr,
    /// Destination IPv6 address.
    pub dst: Ipv6Addr,
}

/// Chooses SAM/DAM (stateless, `SAC`/`DAC` = 0 case only) for `addr`:
/// `(mode, elided)`. [`encode_unicast`] tries [`AddressContexts::find`]
/// first and only falls back to this.
fn addr_mode(addr: &Ipv6Addr, l2: Option<&L2Addr>) -> (u8, bool) {
    if let Some(l2) = l2
        && *addr == link_local_from_l2(l2)
    {
        return (0b11, true);
    }
    (0b00, false)
}

/// UDP port compression (RFC 6282 §4.3.3): the ports RFC 6282 defines
/// as "compressible" are `0xf0b0..=0xf0bf` (fits in the 4-bit inline
/// form) — checked from the outside in (both-4-bit, then either-8-bit,
/// then neither) so the most-compressed applicable mode always wins.
const NHC_PORT_4BIT_BASE: u16 = 0xf0b0;
const NHC_PORT_8BIT_BASE: u16 = 0xf000;

/// RFC 6282 §4.3.3's port field: `(P, inline bytes)`.
fn compress_ports(src: u16, dst: u16) -> (u8, Vec<u8>) {
    let four_bit = |p: u16| (NHC_PORT_4BIT_BASE..=NHC_PORT_4BIT_BASE + 0x0F).contains(&p);
    let eight_bit = |p: u16| (NHC_PORT_8BIT_BASE..=NHC_PORT_8BIT_BASE + 0xFF).contains(&p);

    if four_bit(src) && four_bit(dst) {
        let byte = (((src - NHC_PORT_4BIT_BASE) as u8) << 4) | ((dst - NHC_PORT_4BIT_BASE) as u8);
        return (0b11, vec![byte]);
    }
    if eight_bit(dst) {
        let mut bytes = src.to_be_bytes().to_vec();
        bytes.push((dst - NHC_PORT_8BIT_BASE) as u8);
        return (0b01, bytes);
    }
    if eight_bit(src) {
        let mut bytes = vec![(src - NHC_PORT_8BIT_BASE) as u8];
        bytes.extend_from_slice(&dst.to_be_bytes());
        return (0b10, bytes);
    }
    let mut bytes = src.to_be_bytes().to_vec();
    bytes.extend_from_slice(&dst.to_be_bytes());
    (0b00, bytes)
}

fn read_u16(data: &[u8], idx: &mut usize) -> Result<u16, CodecError> {
    let bytes: [u8; 2] = data
        .get(*idx..*idx + 2)
        .ok_or(CodecError::Truncated)?
        .try_into()
        .expect("range of width 2");
    *idx += 2;
    Ok(u16::from_be_bytes(bytes))
}

/// Reverses [`compress_ports`].
fn decompress_ports(p: u8, data: &[u8], idx: &mut usize) -> Result<(u16, u16), CodecError> {
    match p {
        0b00 => Ok((read_u16(data, idx)?, read_u16(data, idx)?)),
        0b01 => {
            let src = read_u16(data, idx)?;
            let &dst_low = data.get(*idx).ok_or(CodecError::Truncated)?;
            *idx += 1;
            Ok((src, NHC_PORT_8BIT_BASE | u16::from(dst_low)))
        }
        0b10 => {
            let &src_low = data.get(*idx).ok_or(CodecError::Truncated)?;
            *idx += 1;
            let dst = read_u16(data, idx)?;
            Ok((NHC_PORT_8BIT_BASE | u16::from(src_low), dst))
        }
        _ => {
            let &byte = data.get(*idx).ok_or(CodecError::Truncated)?;
            *idx += 1;
            let src = NHC_PORT_4BIT_BASE | u16::from(byte >> 4);
            let dst = NHC_PORT_4BIT_BASE | u16::from(byte & 0x0F);
            Ok((src, dst))
        }
    }
}

/// The Internet checksum (RFC 1071): sums `data` as big-endian 16-bit
/// words (a trailing odd byte is the high byte of one more word, low
/// byte zero), folds carries beyond 16 bits back in, then returns the
/// one's complement — the checksum field's actual on-wire value.
/// Verified against RFC 1071 §3's own worked example: bytes
/// `00 01 f2 03 f4 f5 f6 f7` sum (before complementing) to `0xddf2`.
fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let [last] = *remainder {
        sum += u32::from(last) << 8;
    }
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// RFC 2460 §8.1's IPv6 pseudo-header UDP checksum, over `header`'s
/// src/dst, an RFC 768 UDP header (with the checksum field zeroed) for
/// `src_port`/`dst_port`, and `udp_payload`. Used to recompute a
/// checksum [`decompress`] finds elided (NHC-UDP's `C=1`) — this
/// crate's own [`compress`] never elides one, so it never needs to call
/// this itself.
fn udp_checksum(header: &Ipv6Header, src_port: u16, dst_port: u16, udp_payload: &[u8]) -> u16 {
    debug_assert!(
        udp_payload.len() <= usize::from(u16::MAX) - 8,
        "a UDP datagram (header + payload) can't exceed u16::MAX bytes"
    );
    let udp_len = 8 + udp_payload.len();

    let mut buf = Vec::with_capacity(40 + udp_len);
    buf.extend_from_slice(&header.src.octets());
    buf.extend_from_slice(&header.dst.octets());
    buf.extend_from_slice(&(udp_len as u32).to_be_bytes());
    buf.extend_from_slice(&[0, 0, 0, 17]); // zero(3) + Next Header (UDP)
    buf.extend_from_slice(&src_port.to_be_bytes());
    buf.extend_from_slice(&dst_port.to_be_bytes());
    buf.extend_from_slice(&(udp_len as u16).to_be_bytes());
    buf.extend_from_slice(&[0, 0]); // checksum field, zeroed for computation
    buf.extend_from_slice(udp_payload);

    match internet_checksum(&buf) {
        // RFC 2460 §8.1: IPv6 requires a non-zero UDP checksum; a
        // computed value of exactly 0 is transmitted as all-ones instead.
        0 => 0xFFFF,
        nonzero => nonzero,
    }
}

/// If `header.next_header` is UDP (17) and `payload` starts with a full
/// 8-byte UDP header, compresses it per RFC 6282 §4.3.3 (LOWPAN_NHC
/// UDP) — ports only; this crate's encoder never elides the checksum
/// (`C=0` always — it already has a real checksum from the caller, so
/// passing it through unchanged can never be wrong, unlike recomputing
/// one and risking a mismatch with what the caller actually meant to
/// send). Returns `(nhc_header_bytes, udp_payload_data)`: the first
/// takes the wire position `header.next_header`'s own inline byte
/// otherwise would (RFC 6282's LOWPAN_NHC replaces the Next Header
/// field in place, before the addresses — it doesn't move next-header
/// data to the end of the message), and the second is what follows the
/// addresses, same as any other payload. `None` if `payload` is too
/// short to contain a UDP header — an implausible input for a caller
/// claiming `next_header: 17`, but [`compress`] never fails outright,
/// so this just skips the optimization and falls back to a plain
/// inline next-header instead.
/// Options controlling optional RFC 6282 compression behaviors.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CompressOptions {
    /// Elide the UDP checksum (`C=1`, RFC 6282 §4.3.3). Callers must only
    /// enable this when upper-layer integrity protection is guaranteed;
    /// [`decompress`] recomputes the checksum from the IPv6 pseudo-header.
    pub elide_udp_checksum: bool,
}

const EID_NESTED_IPV6: u8 = 7;
const PROTO_IPV6: u8 = 41;
const MAX_IPV6_NESTING: usize = 4;

fn nhc_udp(payload: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    nhc_udp_with_options(payload, CompressOptions::default())
}

fn nhc_udp_with_options(payload: &[u8], options: CompressOptions) -> Option<(Vec<u8>, &[u8])> {
    let udp_header = payload.get(..8)?;
    let src_port = u16::from_be_bytes(udp_header.get(0..2)?.try_into().ok()?);
    let dst_port = u16::from_be_bytes(udp_header.get(2..4)?.try_into().ok()?);
    let udp_len = u16::from_be_bytes(udp_header.get(4..6)?.try_into().ok()?);
    let checksum = udp_header.get(6..8)?;
    let udp_payload = payload.get(8..)?;
    if usize::from(udp_len) != 8 + udp_payload.len() {
        return None;
    }

    let (p, port_bytes) = compress_ports(src_port, dst_port);
    let c_bit = if options.elide_udp_checksum {
        0x04
    } else {
        0x00
    };
    let mut nhc =
        Vec::with_capacity(1 + port_bytes.len() + if options.elide_udp_checksum { 0 } else { 2 });
    nhc.push(0xF0 | c_bit | p);
    nhc.extend_from_slice(&port_bytes);
    if !options.elide_udp_checksum {
        nhc.extend_from_slice(checksum);
    }
    Some((nhc, udp_payload))
}

/// RFC 6282 §4.2's 3-bit EID <-> the IANA Protocol Number
/// (iana.org/assignments/protocol-numbers) it stands for. `7` (nested
/// IPv6 header) and `5`/`6` (reserved) have no protocol mapping — that
/// EID chains to another LOWPAN_IPHC header rather than LOWPAN_NHC and
/// is a different, out-of-scope mechanism (see the module doc).
const EID_HOP_BY_HOP: u8 = 0;
const EID_ROUTING: u8 = 1;
const EID_FRAGMENT: u8 = 2;
const EID_DESTINATION_OPTIONS: u8 = 3;
const EID_MOBILITY: u8 = 4;
const PROTO_HOP_BY_HOP: u8 = 0;
const PROTO_ROUTING: u8 = 43;
const PROTO_FRAGMENT: u8 = 44;
const PROTO_DESTINATION_OPTIONS: u8 = 60;
const PROTO_MOBILITY: u8 = 135;

fn eid_to_protocol(eid: u8) -> Option<u8> {
    match eid {
        EID_HOP_BY_HOP => Some(PROTO_HOP_BY_HOP),
        EID_ROUTING => Some(PROTO_ROUTING),
        EID_FRAGMENT => Some(PROTO_FRAGMENT),
        EID_DESTINATION_OPTIONS => Some(PROTO_DESTINATION_OPTIONS),
        EID_MOBILITY => Some(PROTO_MOBILITY),
        _ => None,
    }
}

fn protocol_to_eid(protocol: u8) -> Option<u8> {
    match protocol {
        PROTO_HOP_BY_HOP => Some(EID_HOP_BY_HOP),
        PROTO_ROUTING => Some(EID_ROUTING),
        PROTO_FRAGMENT => Some(EID_FRAGMENT),
        PROTO_DESTINATION_OPTIONS => Some(EID_DESTINATION_OPTIONS),
        PROTO_MOBILITY => Some(EID_MOBILITY),
        _ => None,
    }
}

/// A real IPv6 extension header chain is always short; this bounds
/// [`NextHeaderField::read`]'s parse loop against a malformed/adversarial
/// chain that never terminates in a `Udp` or inline tail.
const MAX_NHC_EXT_HEADERS: usize = 8;

/// RFC 2460's own Hdr Ext Len field is 8 bits, so a real (reconstructed)
/// extension header can never exceed `(255 + 1) * 8` octets.
const MAX_EXT_HEADER_OCTETS: usize = 2048;

/// One parsed LOWPAN_NHC IPv6 Extension Header layer (RFC 6282 §4.2):
/// which header it is, and its content (everything but the Next Header
/// and Hdr Ext Len fields, which [`NextHeaderField::finish`] reconstructs
/// once the whole chain — and so every layer's resolved Next Header
/// value — is known).
struct ExtHeaderLayer {
    protocol: u8,
    options: Vec<u8>,
}

/// What follows the last extension header layer (or the IPv6 header
/// itself, if there are none): a plain protocol number with uncompressed
/// data after it, or LOWPAN_NHC UDP (RFC 6282 §4.3).
enum NextHeaderTail {
    Inline(u8),
    Udp {
        src_port: u16,
        dst_port: u16,
        checksum: Option<u16>,
    },
    /// RFC 6282 §4.2 `EID=7` (`0xEE`, `NH=0`): next bytes are a nested
    /// `LOWPAN_IPHC` header representing an encapsulated IPv6 packet (proto 41).
    NestedIpv6,
}

/// The Next Header field's decoded form: zero or more chained
/// [`ExtHeaderLayer`]s (outermost first) followed by a [`NextHeaderTail`].
/// Resolving each layer's own Next Header byte and (for a `Udp` tail,
/// only if elided) its checksum happens after the addresses are parsed,
/// since the checksum needs them; see [`NextHeaderField::finish`].
struct NextHeaderField {
    ext_layers: Vec<ExtHeaderLayer>,
    tail: NextHeaderTail,
}

impl NextHeaderField {
    /// Reads the Next Header field from its wire position (right after
    /// `HLIM`, before the addresses): the plain inline byte (`nh == 0`),
    /// or a chain of LOWPAN_NHC dispatch bytes (`nh == 1`) — IPv6
    /// Extension Header forms (§4.2) chaining into either another one,
    /// UDP (§4.3.3), or a plain inline byte of their own.
    fn read(nh: u8, data: &[u8], idx: &mut usize) -> Result<Self, CodecError> {
        if nh == 0 {
            let &v = data.get(*idx).ok_or(CodecError::Truncated)?;
            *idx += 1;
            return Ok(Self {
                ext_layers: Vec::new(),
                tail: NextHeaderTail::Inline(v),
            });
        }
        let mut ext_layers = Vec::new();
        for _ in 0..MAX_NHC_EXT_HEADERS {
            let &dispatch = data.get(*idx).ok_or(CodecError::Truncated)?;
            *idx += 1;
            if dispatch & 0xF8 == 0xF0 {
                let checksum_elided = (dispatch >> 2) & 1 == 1;
                let p = dispatch & 0b11;
                let (src_port, dst_port) = decompress_ports(p, data, idx)?;
                let checksum = if checksum_elided {
                    None
                } else {
                    Some(read_u16(data, idx)?)
                };
                return Ok(Self {
                    ext_layers,
                    tail: NextHeaderTail::Udp {
                        src_port,
                        dst_port,
                        checksum,
                    },
                });
            }
            if dispatch & 0xF0 != 0xE0 {
                return Err(CodecError::InvalidHeader(
                    "unrecognized LOWPAN_NHC dispatch".into(),
                ));
            }
            let eid = (dispatch >> 1) & 0b111;
            if eid == EID_NESTED_IPV6 {
                if dispatch & 1 != 0 {
                    return Err(CodecError::InvalidHeader(
                        "EID=7 nested IPv6 NHC must have NH=0".into(),
                    ));
                }
                return Ok(Self {
                    ext_layers,
                    tail: NextHeaderTail::NestedIpv6,
                });
            }
            let Some(protocol) = eid_to_protocol(eid) else {
                return Err(CodecError::InvalidHeader(format!(
                    "unsupported IPv6 extension header NHC EID {eid}"
                )));
            };
            if dispatch & 1 == 0 {
                let &declared_next = data.get(*idx).ok_or(CodecError::Truncated)?;
                *idx += 1;
                let options = if eid == EID_FRAGMENT {
                    // RFC 6282 §4.2: Fragment Header has no Length byte; 7 fixed bytes
                    // follow (1-byte Reserved + 2-byte FragOffset/M + 4-byte ID).
                    let opts = data.get(*idx..*idx + 7).ok_or(CodecError::Truncated)?;
                    *idx += 7;
                    opts.to_vec()
                } else {
                    let &length = data.get(*idx).ok_or(CodecError::Truncated)?;
                    *idx += 1;
                    let length = usize::from(length);
                    let opts = data.get(*idx..*idx + length).ok_or(CodecError::Truncated)?;
                    *idx += length;
                    opts.to_vec()
                };
                ext_layers.push(ExtHeaderLayer { protocol, options });
                return Ok(Self {
                    ext_layers,
                    tail: NextHeaderTail::Inline(declared_next),
                });
            }

            let options = if eid == EID_FRAGMENT {
                let opts = data.get(*idx..*idx + 7).ok_or(CodecError::Truncated)?;
                *idx += 7;
                opts.to_vec()
            } else {
                let &length = data.get(*idx).ok_or(CodecError::Truncated)?;
                *idx += 1;
                let length = usize::from(length);
                let opts = data.get(*idx..*idx + length).ok_or(CodecError::Truncated)?;
                *idx += length;
                opts.to_vec()
            };
            ext_layers.push(ExtHeaderLayer { protocol, options });
        }
        Err(CodecError::InvalidHeader(
            "too many chained IPv6 extension header NHC layers".into(),
        ))
    }

    /// Once the addresses are known, resolves the real outermost
    /// `next_header` value and the trailing payload: every ext-header
    /// layer's own RFC 2460 shape (Next Header + Hdr Ext Len + options,
    /// padded to a multiple of 8 octets per §4.2's padding-restoration
    /// requirement) reconstructed and prepended, innermost first, ending
    /// in the tail's own bytes (a reconstructed plain UDP header,
    /// recomputing the checksum via [`udp_checksum`] if elided, or the
    /// unchanged rest of `data` for an inline tail).
    fn finish<'a>(
        self,
        data: &'a [u8],
        idx: usize,
        header: &Ipv6Header,
    ) -> Result<(u8, std::borrow::Cow<'a, [u8]>), CodecError> {
        let (tail_protocol, tail_bytes) = match self.tail {
            NextHeaderTail::Inline(v) => {
                let rest = data
                    .get(idx..)
                    .expect("idx <= data.len(), checked by the caller");
                (v, rest.to_vec())
            }
            NextHeaderTail::Udp {
                src_port,
                dst_port,
                checksum,
            } => {
                let udp_payload = data.get(idx..).ok_or(CodecError::Truncated)?;
                let udp_len = 8usize
                    .checked_add(udp_payload.len())
                    .and_then(|n| u16::try_from(n).ok())
                    .ok_or_else(|| {
                        CodecError::InvalidHeader(
                            "NHC-UDP payload exceeds 65535-byte UDP length".into(),
                        )
                    })?;
                let checksum = match checksum {
                    Some(c) => c,
                    None => udp_checksum(header, src_port, dst_port, udp_payload),
                };
                let mut body = Vec::with_capacity(8 + udp_payload.len());
                body.extend_from_slice(&src_port.to_be_bytes());
                body.extend_from_slice(&dst_port.to_be_bytes());
                body.extend_from_slice(&udp_len.to_be_bytes());
                body.extend_from_slice(&checksum.to_be_bytes());
                body.extend_from_slice(udp_payload);
                (17, body)
            }
            NextHeaderTail::NestedIpv6 => {
                let rest = data
                    .get(idx..)
                    .expect("idx <= data.len(), checked by the caller");
                (PROTO_IPV6, rest.to_vec())
            }
        };

        if self.ext_layers.is_empty() {
            return Ok((tail_protocol, std::borrow::Cow::Owned(tail_bytes)));
        }
        let mut next_protocol = tail_protocol;
        let mut reconstructed = tail_bytes;
        for layer in self.ext_layers.into_iter().rev() {
            let mut header_bytes =
                reconstruct_ext_header(layer.protocol, next_protocol, &layer.options)?;
            header_bytes.extend_from_slice(&reconstructed);
            reconstructed = header_bytes;
            next_protocol = layer.protocol;
        }
        Ok((next_protocol, std::borrow::Cow::Owned(reconstructed)))
    }
}

fn push_ipv6_padding(out: &mut Vec<u8>, pad: usize) {
    match pad {
        0 => {}
        1 => out.push(0x00),
        n => {
            out.push(0x01);
            out.push((n - 2) as u8);
            out.resize(out.len() + (n - 2), 0x00);
        }
    }
}

/// Rebuilds one RFC 2460 IPv6 Extension Header (Next Header, Hdr Ext Len,
/// options) from a LOWPAN_NHC layer's `options`, restoring trailing
/// Pad1/PadN if the compressor elided it (RFC 6282 §4.2: "A decompressor
/// MUST ensure that the containing header is padded out to a multiple of
/// 8 octets").
fn reconstruct_ext_header(
    layer_protocol: u8,
    next_header: u8,
    options: &[u8],
) -> Result<Vec<u8>, CodecError> {
    if layer_protocol == PROTO_FRAGMENT {
        if options.len() != 7 {
            return Err(CodecError::InvalidHeader(
                "IPv6 Fragment extension header must carry 7 bytes (Reserved + FragOffset/ID)"
                    .into(),
            ));
        }
        let mut out = Vec::with_capacity(8);
        out.push(next_header);
        out.extend_from_slice(options);
        return Ok(out);
    }

    let unpadded_len = 2 + options.len();
    let padded_len = unpadded_len.div_ceil(8) * 8;
    if padded_len > MAX_EXT_HEADER_OCTETS {
        return Err(CodecError::InvalidHeader(format!(
            "reconstructed IPv6 extension header ({padded_len} octets) exceeds the RFC 2460 Hdr Ext Len limit"
        )));
    }
    let mut out = Vec::with_capacity(padded_len);
    out.push(next_header);
    out.push(((padded_len / 8) - 1) as u8);
    out.extend_from_slice(options);
    if matches!(layer_protocol, PROTO_HOP_BY_HOP | PROTO_DESTINATION_OPTIONS) {
        push_ipv6_padding(&mut out, padded_len - unpadded_len);
    } else if padded_len != unpadded_len {
        return Err(CodecError::InvalidHeader(
            "non-option IPv6 extension header is not 8-octet aligned".into(),
        ));
    }
    debug_assert_eq!(out.len(), padded_len);
    Ok(out)
}

/// Parses `payload` as a plain (uncompressed) RFC 2460 IPv6 Extension
/// Header matching `next_header`, returning its own Next Header byte,
/// options, and whatever follows it. `None` if `next_header` isn't one
/// of the 5 protocols RFC 6282 §4.2 covers, or `payload` doesn't parse
/// as one — [`compress`] falls back to a plain inline Next Header byte
/// either way, same as [`nhc_udp`]'s fallback.
fn parse_plain_ext_header(next_header: u8, payload: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    protocol_to_eid(next_header)?;
    let &inner_next = payload.first()?;
    if next_header == PROTO_FRAGMENT {
        // RFC 2460 §4.5: fixed 8-octet Fragment Header (no Hdr Ext Len).
        let options = payload.get(1..8)?;
        let rest = payload.get(8..)?;
        return Some((inner_next, options, rest));
    }
    let &hdr_ext_len = payload.get(1)?;
    let total_len = (usize::from(hdr_ext_len) + 1) * 8;
    let options = payload.get(2..total_len)?;
    let rest = payload.get(total_len..)?;
    Some((inner_next, options, rest))
}

fn parse_plain_ipv6_packet(bytes: &[u8]) -> Option<(Ipv6Header, &[u8])> {
    let hdr = bytes.get(..40)?;
    let vtc_fl = u32::from_be_bytes(hdr.get(0..4)?.try_into().ok()?);
    if (vtc_fl >> 28) != 6 {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes(hdr.get(4..6)?.try_into().ok()?));
    let body = bytes.get(40..)?;
    if payload_len != body.len() {
        return None;
    }
    let traffic_class = ((vtc_fl >> 20) & 0xFF) as u8;
    let flow_label = vtc_fl & 0x000F_FFFF;
    let next_header = *hdr.get(6)?;
    let hop_limit = *hdr.get(7)?;
    let src_bytes: [u8; 16] = hdr.get(8..24)?.try_into().ok()?;
    let dst_bytes: [u8; 16] = hdr.get(24..40)?.try_into().ok()?;
    Some((
        Ipv6Header {
            traffic_class,
            flow_label,
            next_header,
            hop_limit,
            src: Ipv6Addr::from(src_bytes),
            dst: Ipv6Addr::from(dst_bytes),
        },
        body,
    ))
}

fn serialize_ipv6_header(header: &Ipv6Header, payload_len: usize) -> Result<[u8; 40], CodecError> {
    let plen = u16::try_from(payload_len)
        .map_err(|_| CodecError::InvalidHeader("nested IPv6 payload exceeds 65535 bytes".into()))?;
    let mut out = [0u8; 40];
    let vtc_fl =
        (6u32 << 28) | (u32::from(header.traffic_class) << 20) | (header.flow_label & 0x000F_FFFF);
    if let Some(s) = out.get_mut(0..4) {
        s.copy_from_slice(&vtc_fl.to_be_bytes());
    }
    if let Some(s) = out.get_mut(4..6) {
        s.copy_from_slice(&plen.to_be_bytes());
    }
    if let Some(b) = out.get_mut(6) {
        *b = header.next_header;
    }
    if let Some(b) = out.get_mut(7) {
        *b = header.hop_limit;
    }
    if let Some(s) = out.get_mut(8..24) {
        s.copy_from_slice(&header.src.octets());
    }
    if let Some(s) = out.get_mut(24..40) {
        s.copy_from_slice(&header.dst.octets());
    }
    Ok(out)
}

fn compress_ext_chain(
    mut next_header: u8,
    mut payload: &[u8],
    options: CompressOptions,
    src_l2: Option<&L2Addr>,
    dst_l2: Option<&L2Addr>,
    contexts: &AddressContexts,
    nesting_left: usize,
) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut nhc = Vec::new();
    let mut encoded_any = false;

    for layer in 1..=MAX_NHC_EXT_HEADERS {
        if let Some((inner_next, ext_opts, rest)) = parse_plain_ext_header(next_header, payload)
            && let Some(eid) = protocol_to_eid(next_header)
        {
            let can_chain_ext = parse_plain_ext_header(inner_next, rest).is_some()
                && protocol_to_eid(inner_next).is_some();
            let can_chain_udp = inner_next == 17 && nhc_udp_with_options(rest, options).is_some();
            let can_chain_ipv6 = nesting_left > 0
                && inner_next == PROTO_IPV6
                && parse_plain_ipv6_packet(rest).is_some();
            // What follows the last layer that `NextHeaderField::read` accepts
            // must stay uncompressed.
            let can_chain = can_chain_ext || can_chain_udp || can_chain_ipv6;
            let layer_nh = u8::from(layer < MAX_NHC_EXT_HEADERS && can_chain);
            nhc.push(0xE0 | (eid << 1) | layer_nh);
            if layer_nh == 0 {
                nhc.push(inner_next);
            }
            if eid != EID_FRAGMENT {
                let length: u8 = ext_opts.len().try_into().ok()?;
                nhc.push(length);
            }
            nhc.extend_from_slice(ext_opts);
            encoded_any = true;
            next_header = inner_next;
            payload = rest;
            if layer_nh == 0 {
                return Some((nhc, payload.to_vec()));
            }
            continue;
        }
        break;
    }

    if next_header == PROTO_IPV6
        && nesting_left > 0
        && let Some((inner_hdr, inner_body)) = parse_plain_ipv6_packet(payload)
    {
        nhc.push(0xE0 | (EID_NESTED_IPV6 << 1)); // EID=7, NH=0
        let inner_wire = compress_inner(
            &inner_hdr,
            inner_body,
            src_l2,
            dst_l2,
            contexts,
            options,
            nesting_left - 1,
        );
        nhc.extend_from_slice(&inner_wire);
        return Some((nhc, Vec::new()));
    }

    if next_header == 17
        && let Some((udp_nhc, udp_payload)) = nhc_udp_with_options(payload, options)
    {
        nhc.extend_from_slice(&udp_nhc);
        return Some((nhc, udp_payload.to_vec()));
    }

    encoded_any.then(|| (nhc, payload.to_vec()))
}

#[allow(dead_code)]
fn nhc_ext_header(next_header: u8, payload: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (inner_next, options, rest) = parse_plain_ext_header(next_header, payload)?;
    let eid = protocol_to_eid(next_header)?;

    let chained_udp = (inner_next == 17).then(|| nhc_udp(rest)).flatten();
    let layer_nh = u8::from(chained_udp.is_some());
    let dispatch = 0xE0 | (eid << 1) | layer_nh;

    let mut nhc = Vec::with_capacity(3 + options.len());
    nhc.push(dispatch);
    if layer_nh == 0 {
        nhc.push(inner_next);
    }
    if eid != EID_FRAGMENT {
        let length: u8 = options.len().try_into().ok()?;
        nhc.push(length);
    }
    nhc.extend_from_slice(options);

    let tail_payload = match chained_udp {
        Some((udp_nhc, udp_payload)) => {
            nhc.extend_from_slice(&udp_nhc);
            udp_payload.to_vec()
        }
        None => rest.to_vec(),
    };
    Some((nhc, tail_payload))
}

/// One unicast address's chosen wire encoding — `stateful` is the
/// SAC/DAC bit, `mode` the 2-bit SAM/DAM, `context_id` the CID to
/// record in the extension byte (only meaningful when `stateful`), and
/// `inline` whatever bytes must follow in the message body.
struct AddressEncoding {
    stateful: bool,
    mode: u8,
    context_id: Option<u8>,
    inline: Vec<u8>,
}

/// Chooses how to encode a unicast `addr` (source, or a non-multicast
/// destination): context-based (RFC 6282 §3.1.2) if `contexts` has a
/// matching prefix, else the stateless (link-local) scheme.
/// `unspecified_allowed` opts into RFC 6282 §3.1.1's SAC=1
/// SAM=00 "the unspecified address `::`" special case — true for a
/// source address, false for a destination (`DAM=00` with `DAC=1` is
/// reserved there, not `::`).
fn encode_unicast(
    addr: &Ipv6Addr,
    l2: Option<&L2Addr>,
    contexts: &AddressContexts,
    unspecified_allowed: bool,
) -> AddressEncoding {
    if unspecified_allowed && *addr == Ipv6Addr::UNSPECIFIED {
        return AddressEncoding {
            stateful: true,
            mode: 0b00,
            context_id: None,
            inline: Vec::new(),
        };
    }

    if let Some((cid, ctx)) = contexts.find(addr) {
        let iid = addr_iid(addr);
        if let Some(l2) = l2
            && merged_address(&ctx.prefix, ctx.len, iid_from_l2(l2)) == *addr
        {
            return AddressEncoding {
                stateful: true,
                mode: 0b11,
                context_id: Some(cid),
                inline: Vec::new(),
            };
        }
        if let Some(short) = short_iid_form(iid)
            && merged_address(&ctx.prefix, ctx.len, iid_from_short_form(short)) == *addr
        {
            return AddressEncoding {
                stateful: true,
                mode: 0b10,
                context_id: Some(cid),
                inline: short.to_vec(),
            };
        }
        if merged_address(&ctx.prefix, ctx.len, iid) == *addr {
            return AddressEncoding {
                stateful: true,
                mode: 0b01,
                context_id: Some(cid),
                inline: iid.to_vec(),
            };
        }
    }

    let (mode, elided) = addr_mode(addr, l2);
    AddressEncoding {
        stateful: false,
        mode,
        context_id: None,
        inline: if elided {
            Vec::new()
        } else {
            addr.octets().to_vec()
        },
    }
}

/// RFC 6282 §3.2.3 Figure 9 (`ff02::00XX`, `DAM=11`): the fixed-pattern
/// bytes an 8-bit compressed multicast address must match.
fn multicast_8bit(addr: &Ipv6Addr) -> Option<u8> {
    let o = addr.octets();
    (o[0] == 0xff && o[1] == 0x02 && o[2..15] == [0u8; 13]).then_some(o[15])
}

/// Figure 8 (`ffFS::00GG:GGGG`, `DAM=10`).
fn multicast_32bit(addr: &Ipv6Addr) -> Option<[u8; 4]> {
    let o = addr.octets();
    (o[0] == 0xff && o[2..12] == [0u8; 10] && o[12] == 0x00).then_some([o[1], o[13], o[14], o[15]])
}

/// Figure 7 (`ffFS::00GG:GGGG:GGGG`, `DAM=01`).
fn multicast_48bit(addr: &Ipv6Addr) -> Option<[u8; 6]> {
    let o = addr.octets();
    (o[0] == 0xff && o[2..10] == [0u8; 8] && o[10] == 0x00)
        .then_some([o[1], o[11], o[12], o[13], o[14], o[15]])
}

fn multicast_from_8bit(group: u8) -> Ipv6Addr {
    let mut o = [0u8; 16];
    o[0] = 0xff;
    o[1] = 0x02;
    o[15] = group;
    Ipv6Addr::from(o)
}

fn multicast_from_32bit(inline: [u8; 4]) -> Ipv6Addr {
    let mut o = [0u8; 16];
    o[0] = 0xff;
    o[1] = inline[0];
    o[13] = inline[1];
    o[14] = inline[2];
    o[15] = inline[3];
    Ipv6Addr::from(o)
}

fn multicast_from_48bit(inline: [u8; 6]) -> Ipv6Addr {
    let mut o = [0u8; 16];
    o[0] = 0xff;
    o[1] = inline[0];
    o[11] = inline[1];
    o[12] = inline[2];
    o[13] = inline[3];
    o[14] = inline[4];
    o[15] = inline[5];
    Ipv6Addr::from(o)
}

/// RFC 6282 §3.2.4 Figure 10 / RFC 3306/3956 Unicast-Prefix-based
/// Multicast: `flags`/`scope`/`riid`/`group` are the 6 inline bytes;
/// the network prefix and its length come from `ctx`.
fn multicast_from_context(
    flags: u8,
    scope: u8,
    riid: u8,
    group: [u8; 4],
    ctx: &AddressContext,
) -> Result<Ipv6Addr, CodecError> {
    if ctx.len > 64 {
        return Err(CodecError::InvalidHeader(
            "stateful multicast context length exceeds 64 bits".into(),
        ));
    }
    let mut o = [0u8; 16];
    o[0] = 0xff;
    o[1] = (flags << 4) | scope;
    o[2] = riid;
    o[3] = ctx.len;
    o[4..12].copy_from_slice(&masked_prefix_8(&ctx.prefix, ctx.len));
    o[12..16].copy_from_slice(&group);
    Ok(Ipv6Addr::from(o))
}

/// Chooses how to encode a multicast destination (RFC 6282 §3.2.3/§3.2.4):
/// context-based first (smallest, 6 bytes), then the stateless forms from
/// smallest to largest, falling back to full 128-bit inline.
fn encode_multicast(addr: &Ipv6Addr, contexts: &AddressContexts) -> AddressEncoding {
    if let Some((cid, _)) = contexts.find_multicast_prefix(addr) {
        let o = addr.octets();
        return AddressEncoding {
            stateful: true,
            mode: 0b00,
            context_id: Some(cid),
            inline: vec![o[1], o[2], o[12], o[13], o[14], o[15]],
        };
    }
    if let Some(g) = multicast_8bit(addr) {
        return AddressEncoding {
            stateful: false,
            mode: 0b11,
            context_id: None,
            inline: vec![g],
        };
    }
    if let Some(g) = multicast_32bit(addr) {
        return AddressEncoding {
            stateful: false,
            mode: 0b10,
            context_id: None,
            inline: g.to_vec(),
        };
    }
    if let Some(g) = multicast_48bit(addr) {
        return AddressEncoding {
            stateful: false,
            mode: 0b01,
            context_id: None,
            inline: g.to_vec(),
        };
    }
    AddressEncoding {
        stateful: false,
        mode: 0b00,
        context_id: None,
        inline: addr.octets().to_vec(),
    }
}

/// Compresses `header` per RFC 6282 IPHC with default options.
pub fn compress(
    header: &Ipv6Header,
    payload: &[u8],
    src_l2: Option<&L2Addr>,
    dst_l2: Option<&L2Addr>,
    contexts: &AddressContexts,
) -> Vec<u8> {
    compress_with_options(
        header,
        payload,
        src_l2,
        dst_l2,
        contexts,
        CompressOptions::default(),
    )
}

/// Compresses `header` per RFC 6282 IPHC with configurable [`CompressOptions`],
/// supporting chained extension headers, optional `C=1` elided UDP checksum,
/// and iterative `EID=7` nested IPv6 headers (up to `MAX_IPV6_NESTING`).
pub fn compress_with_options(
    header: &Ipv6Header,
    payload: &[u8],
    src_l2: Option<&L2Addr>,
    dst_l2: Option<&L2Addr>,
    contexts: &AddressContexts,
    options: CompressOptions,
) -> Vec<u8> {
    compress_inner(
        header,
        payload,
        src_l2,
        dst_l2,
        contexts,
        options,
        MAX_IPV6_NESTING,
    )
}

fn compress_inner(
    header: &Ipv6Header,
    payload: &[u8],
    src_l2: Option<&L2Addr>,
    dst_l2: Option<&L2Addr>,
    contexts: &AddressContexts,
    options: CompressOptions,
    nesting_left: usize,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + payload.len());

    let tf_elided = header.traffic_class == 0 && header.flow_label == 0;
    let tf = if tf_elided { 0b11 } else { 0b00 };
    let (hlim, hlim_inline) = match header.hop_limit {
        1 => (0b01, false),
        64 => (0b10, false),
        255 => (0b11, false),
        _ => (0b00, true),
    };

    let nhc = compress_ext_chain(
        header.next_header,
        payload,
        options,
        src_l2,
        dst_l2,
        contexts,
        nesting_left,
    );
    let nh = u8::from(nhc.is_some());
    let byte0 = 0x60 | (tf << 3) | (nh << 2) | hlim;

    let is_multicast = header.dst.is_multicast();
    let src = encode_unicast(&header.src, src_l2, contexts, true);
    let dst = if is_multicast {
        encode_multicast(&header.dst, contexts)
    } else {
        encode_unicast(&header.dst, dst_l2, contexts, false)
    };

    let cid = u8::from(src.context_id.is_some() || dst.context_id.is_some());
    let m = u8::from(is_multicast);
    let byte1 = (cid << 7)
        | (u8::from(src.stateful) << 6)
        | (src.mode << 4)
        | (m << 3)
        | (u8::from(dst.stateful) << 2)
        | dst.mode;

    out.push(byte0);
    out.push(byte1);
    if cid == 1 {
        out.push((src.context_id.unwrap_or(0) << 4) | dst.context_id.unwrap_or(0));
    }

    if !tf_elided {
        // RFC 6282 §3.2.1: ECN (2 MSB) | DSCP (6 LSB).
        let wire_tc = ((header.traffic_class & 0x03) << 6) | (header.traffic_class >> 2);
        out.push(wire_tc);
        let fl = header.flow_label & 0x000F_FFFF;
        out.push(((fl >> 16) & 0x0F) as u8);
        out.push(((fl >> 8) & 0xFF) as u8);
        out.push((fl & 0xFF) as u8);
    }
    if nh == 0 {
        out.push(header.next_header);
    }
    if hlim_inline {
        out.push(header.hop_limit);
    }
    out.extend_from_slice(&src.inline);
    out.extend_from_slice(&dst.inline);

    match nhc {
        Some((nhc_bytes, tail_payload)) => {
            out.extend_from_slice(&nhc_bytes);
            out.extend_from_slice(&tail_payload);
        }
        None => out.extend_from_slice(payload),
    }
    out
}

fn parse_traffic_class_flow_label(
    tf: u8,
    data: &[u8],
    idx: &mut usize,
) -> Result<(u8, u32), CodecError> {
    match tf {
        0b11 => Ok((0, 0)),
        0b00 => {
            let Some(&[wire_tc, b1, b2, b3]) = data.get(*idx..*idx + 4) else {
                return Err(CodecError::Truncated);
            };
            let tc = ((wire_tc & 0x3F) << 2) | (wire_tc >> 6);
            let fl = ((b1 as u32 & 0x0F) << 16) | ((b2 as u32) << 8) | (b3 as u32);
            *idx += 4;
            Ok((tc, fl))
        }
        0b01 => {
            let Some(&[b0, b1, b2]) = data.get(*idx..*idx + 3) else {
                return Err(CodecError::Truncated);
            };
            let ecn = b0 >> 6;
            let fl = ((b0 as u32 & 0x0F) << 16) | ((b1 as u32) << 8) | (b2 as u32);
            *idx += 3;
            Ok((ecn, fl))
        }
        0b10 => {
            let Some(&wire_tc) = data.get(*idx) else {
                return Err(CodecError::Truncated);
            };
            *idx += 1;
            let tc = ((wire_tc & 0x3F) << 2) | (wire_tc >> 6);
            Ok((tc, 0))
        }
        _ => Err(CodecError::InvalidHeader("unsupported TF mode".into())),
    }
}

fn parse_hop_limit(hlim_mode: u8, data: &[u8], idx: &mut usize) -> Result<u8, CodecError> {
    match hlim_mode {
        0b01 => Ok(1),
        0b10 => Ok(64),
        0b11 => Ok(255),
        _ => {
            let Some(&v) = data.get(*idx) else {
                return Err(CodecError::Truncated);
            };
            *idx += 1;
            Ok(v)
        }
    }
}

fn read_inline_addr(data: &[u8], idx: &mut usize) -> Result<Ipv6Addr, CodecError> {
    let Some(slice) = data.get(*idx..*idx + 16) else {
        return Err(CodecError::Truncated);
    };
    let octets: [u8; 16] = slice
        .try_into()
        .expect("slice came from a range of width 16");
    *idx += 16;
    Ok(Ipv6Addr::from(octets))
}

/// Parses a stateless (`SAC`/`DAC` = 0) unicast address.
fn parse_stateless_addr(
    mode: u8,
    data: &[u8],
    idx: &mut usize,
    l2: Option<&L2Addr>,
) -> Result<Ipv6Addr, CodecError> {
    match mode {
        0b00 => read_inline_addr(data, idx),
        0b01 => {
            let iid: [u8; 8] = data
                .get(*idx..*idx + 8)
                .ok_or(CodecError::Truncated)?
                .try_into()
                .expect("range of width 8");
            *idx += 8;
            Ok(merged_address(
                &[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                64,
                iid,
            ))
        }
        0b10 => {
            let short: [u8; 2] = data
                .get(*idx..*idx + 2)
                .ok_or(CodecError::Truncated)?
                .try_into()
                .expect("range of width 2");
            *idx += 2;
            Ok(merged_address(
                &[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                64,
                iid_from_short_form(short),
            ))
        }
        0b11 => {
            let l2 = l2.ok_or_else(|| {
                CodecError::InvalidHeader("elided address needs an L2 address".into())
            })?;
            Ok(link_local_from_l2(l2))
        }
        _ => Err(CodecError::InvalidHeader("unsupported SAM/DAM mode".into())),
    }
}

/// Parses a context-based (`SAC`/`DAC` = 1) unicast address (RFC 6282
/// §3.1.2). `unspecified_allowed` mirrors [`encode_unicast`]'s: `true`
/// for a source (mode `00` is `::`), `false` for a destination (mode
/// `00` is reserved there).
fn parse_stateful_addr(
    mode: u8,
    cid: u8,
    data: &[u8],
    idx: &mut usize,
    l2: Option<&L2Addr>,
    contexts: &AddressContexts,
    unspecified_allowed: bool,
) -> Result<Ipv6Addr, CodecError> {
    if mode == 0b00 {
        return if unspecified_allowed {
            Ok(Ipv6Addr::UNSPECIFIED)
        } else {
            Err(CodecError::InvalidHeader(
                "DAM 00 with DAC=1 is reserved".into(),
            ))
        };
    }
    let context = contexts.get(cid).ok_or_else(|| {
        CodecError::InvalidHeader(format!("no address context registered for CID {cid}"))
    })?;
    let iid = match mode {
        0b01 => {
            let bytes: [u8; 8] = data
                .get(*idx..*idx + 8)
                .ok_or(CodecError::Truncated)?
                .try_into()
                .expect("range of width 8");
            *idx += 8;
            bytes
        }
        0b10 => {
            let short: [u8; 2] = data
                .get(*idx..*idx + 2)
                .ok_or(CodecError::Truncated)?
                .try_into()
                .expect("range of width 2");
            *idx += 2;
            iid_from_short_form(short)
        }
        _ => {
            let l2 = l2.ok_or_else(|| {
                CodecError::InvalidHeader("elided context address needs an L2 address".into())
            })?;
            iid_from_l2(l2)
        }
    };
    Ok(merged_address(&context.prefix, context.len, iid))
}

/// Decompresses an RFC 6282 IPHC header from the front of `data`,
/// returning the reconstructed header and the remaining (uncompressed)
/// payload. Usually a slice borrowed straight from `data`; owned only
/// when NHC-UDP's checksum was elided (`Cow::Owned`, since the
/// reconstructed UDP header — carrying a recomputed checksum — never
/// existed as contiguous bytes in `data`; this crate's own [`compress`]
/// never elides one, so that path only matters for a peer that does).
/// `contexts` must match whatever [`compress`] used, if stateful
/// (context-based) address compression is in play — see
/// [`AddressContexts`]'s doc.
pub fn decompress<'a>(
    data: &'a [u8],
    src_l2: Option<&L2Addr>,
    dst_l2: Option<&L2Addr>,
    contexts: &AddressContexts,
) -> Result<(Ipv6Header, std::borrow::Cow<'a, [u8]>), CodecError> {
    let (outer_header, outer_payload, nested_layers) =
        decompress_single_layer(data, src_l2, dst_l2, contexts)?;
    if !nested_layers {
        return Ok((outer_header, outer_payload));
    }

    // Iteratively unwrap EID=7 nested IPv6 headers (bounded by MAX_IPV6_NESTING).
    let mut layers: Vec<(Ipv6Header, Vec<u8>)> = Vec::new();
    let mut current_bytes = outer_payload.into_owned();
    let mut outer_ext_prefix: Vec<u8> = Vec::new();
    let current_header = outer_header;
    if current_header.next_header != PROTO_IPV6 {
        // Preserve outer extension headers that precede the nested IPv6 header.
        let mut cursor = current_bytes.as_slice();
        let mut nh = current_header.next_header;
        for _ in 0..MAX_NHC_EXT_HEADERS {
            if let Some((inner_next, _opts, rest)) = parse_plain_ext_header(nh, cursor) {
                let consumed = cursor.len() - rest.len();
                outer_ext_prefix.extend_from_slice(cursor.get(..consumed).unwrap_or(&[]));
                cursor = rest;
                nh = inner_next;
                if nh == PROTO_IPV6 {
                    current_bytes = cursor.to_vec();
                    break;
                }
            } else {
                break;
            }
        }
    }

    for depth in 0..MAX_IPV6_NESTING {
        let (inner_hdr, inner_payload, more_nested) =
            decompress_single_layer(&current_bytes, src_l2, dst_l2, contexts)?;
        if !more_nested {
            let mut inner_full = serialize_ipv6_header(&inner_hdr, inner_payload.len())?.to_vec();
            inner_full.extend_from_slice(&inner_payload);
            let mut acc = inner_full;
            for (hdr, ext_prefix) in layers.into_iter().rev() {
                let mut layer_body = ext_prefix;
                layer_body.extend_from_slice(&acc);
                let mut serialized = serialize_ipv6_header(&hdr, layer_body.len())?.to_vec();
                serialized.extend_from_slice(&layer_body);
                acc = serialized;
            }
            outer_ext_prefix.extend_from_slice(&acc);
            return Ok((current_header, std::borrow::Cow::Owned(outer_ext_prefix)));
        }
        if depth + 1 == MAX_IPV6_NESTING {
            return Err(CodecError::InvalidHeader(
                "nested IPv6 header exceeds maximum nesting depth".into(),
            ));
        }
        let mut inner_ext_prefix = Vec::new();
        let mut next_bytes = inner_payload.into_owned();
        if inner_hdr.next_header != PROTO_IPV6 {
            let mut cursor = next_bytes.as_slice();
            let mut nh = inner_hdr.next_header;
            for _ in 0..MAX_NHC_EXT_HEADERS {
                if let Some((inext, _opts, rest)) = parse_plain_ext_header(nh, cursor) {
                    let consumed = cursor.len() - rest.len();
                    inner_ext_prefix.extend_from_slice(cursor.get(..consumed).unwrap_or(&[]));
                    cursor = rest;
                    nh = inext;
                    if nh == PROTO_IPV6 {
                        next_bytes = cursor.to_vec();
                        break;
                    }
                } else {
                    break;
                }
            }
        }
        layers.push((inner_hdr, inner_ext_prefix));
        current_bytes = next_bytes;
    }

    Err(CodecError::InvalidHeader(
        "nested IPv6 header exceeds maximum nesting depth".into(),
    ))
}

fn decompress_single_layer<'a>(
    data: &'a [u8],
    src_l2: Option<&L2Addr>,
    dst_l2: Option<&L2Addr>,
    contexts: &AddressContexts,
) -> Result<(Ipv6Header, std::borrow::Cow<'a, [u8]>, bool), CodecError> {
    let Some(&[byte0, byte1]) = data.get(0..2) else {
        return Err(CodecError::Truncated);
    };
    let d = parse_iphc_dispatch(byte0, byte1)?;

    let mut idx = 2;
    let (src_cid, dst_cid) = if d.cid_bit == 1 {
        let &byte = data.get(idx).ok_or(CodecError::Truncated)?;
        idx += 1;
        (byte >> 4, byte & 0x0F)
    } else {
        (0, 0)
    };

    let (traffic_class, flow_label) = parse_traffic_class_flow_label(d.tf, data, &mut idx)?;
    let inline_next_header = if d.nh == 0 {
        Some(NextHeaderField::read(0, data, &mut idx)?)
    } else {
        None
    };
    let hop_limit = parse_hop_limit(d.hlim_mode, data, &mut idx)?;

    let (src, dst) = parse_decompress_addresses(
        &d, data, &mut idx, src_cid, dst_cid, src_l2, dst_l2, contexts,
    )?;

    let next_header_field = match inline_next_header {
        Some(field) => field,
        None => NextHeaderField::read(d.nh, data, &mut idx)?,
    };
    let is_nested = matches!(next_header_field.tail, NextHeaderTail::NestedIpv6);
    debug_assert!(
        idx <= data.len(),
        "parsed index must stay within the input slice"
    );

    let mut header = Ipv6Header {
        traffic_class,
        flow_label,
        next_header: 0,
        hop_limit,
        src,
        dst,
    };
    let (next_header, rest) = next_header_field.finish(data, idx, &header)?;
    header.next_header = next_header;
    Ok((header, rest, is_nested))
}

/// The IPHC base's two dispatch bytes (RFC 6282 §3.1), decoded into their
/// individual fields.
struct IphcDispatch {
    tf: u8,
    nh: u8,
    hlim_mode: u8,
    cid_bit: u8,
    sac: u8,
    sam: u8,
    m: u8,
    dac: u8,
    dam: u8,
}

fn parse_iphc_dispatch(byte0: u8, byte1: u8) -> Result<IphcDispatch, CodecError> {
    if byte0 & 0xE0 != 0x60 {
        return Err(CodecError::InvalidHeader(
            "not an IPHC dispatch byte".into(),
        ));
    }
    let d = IphcDispatch {
        tf: (byte0 >> 3) & 0b11,
        nh: (byte0 >> 2) & 0b1,
        hlim_mode: byte0 & 0b11,
        cid_bit: (byte1 >> 7) & 1,
        sac: (byte1 >> 6) & 1,
        sam: (byte1 >> 4) & 0b11,
        m: (byte1 >> 3) & 1,
        dac: (byte1 >> 2) & 1,
        dam: byte1 & 0b11,
    };
    Ok(d)
}

#[allow(clippy::too_many_arguments)]
fn parse_decompress_addresses(
    d: &IphcDispatch,
    data: &[u8],
    idx: &mut usize,
    src_cid: u8,
    dst_cid: u8,
    src_l2: Option<&L2Addr>,
    dst_l2: Option<&L2Addr>,
    contexts: &AddressContexts,
) -> Result<(Ipv6Addr, Ipv6Addr), CodecError> {
    let src = if d.sac == 0 {
        parse_stateless_addr(d.sam, data, idx, src_l2)?
    } else {
        parse_stateful_addr(d.sam, src_cid, data, idx, src_l2, contexts, true)?
    };
    let dst = if d.m == 1 {
        if d.dac == 0 {
            parse_stateless_multicast(d.dam, data, idx)?
        } else {
            parse_stateful_multicast(d.dam, dst_cid, data, idx, contexts)?
        }
    } else if d.dac == 0 {
        parse_stateless_addr(d.dam, data, idx, dst_l2)?
    } else {
        parse_stateful_addr(d.dam, dst_cid, data, idx, dst_l2, contexts, false)?
    };
    Ok((src, dst))
}

/// Parses a stateless (`DAC=0`) multicast destination (RFC 6282 §3.2.3).
fn parse_stateless_multicast(
    dam: u8,
    data: &[u8],
    idx: &mut usize,
) -> Result<Ipv6Addr, CodecError> {
    match dam {
        0b00 => read_inline_addr(data, idx),
        0b01 => {
            let bytes: [u8; 6] = data
                .get(*idx..*idx + 6)
                .ok_or(CodecError::Truncated)?
                .try_into()
                .expect("range of width 6");
            *idx += 6;
            Ok(multicast_from_48bit(bytes))
        }
        0b10 => {
            let bytes: [u8; 4] = data
                .get(*idx..*idx + 4)
                .ok_or(CodecError::Truncated)?
                .try_into()
                .expect("range of width 4");
            *idx += 4;
            Ok(multicast_from_32bit(bytes))
        }
        _ => {
            let &b = data.get(*idx).ok_or(CodecError::Truncated)?;
            *idx += 1;
            Ok(multicast_from_8bit(b))
        }
    }
}

/// Parses a stateful (`DAC=1`) multicast destination (RFC 6282 §3.2.4) —
/// only `DAM=00` (Unicast-Prefix-based) is defined; `01`/`10`/`11` are
/// reserved.
fn parse_stateful_multicast(
    dam: u8,
    cid: u8,
    data: &[u8],
    idx: &mut usize,
    contexts: &AddressContexts,
) -> Result<Ipv6Addr, CodecError> {
    if dam != 0b00 {
        return Err(CodecError::InvalidHeader(
            "reserved stateful multicast DAM mode".into(),
        ));
    }
    let context = contexts.get(cid).ok_or_else(|| {
        CodecError::InvalidHeader(format!("no address context registered for CID {cid}"))
    })?;
    let bytes: [u8; 6] = data
        .get(*idx..*idx + 6)
        .ok_or(CodecError::Truncated)?
        .try_into()
        .expect("range of width 6");
    *idx += 6;
    let flags = bytes[0] >> 4;
    let scope = bytes[0] & 0x0F;
    let riid = bytes[1];
    let group = [bytes[2], bytes[3], bytes[4], bytes[5]];
    multicast_from_context(flags, scope, riid, group, &context)
}

const FRAG_FIRST: u8 = 0xC0;
const FRAG_SUBSEQUENT: u8 = 0xE0;

/// Smallest `mtu` that guarantees every fragment carries at least one
/// payload byte. Below this, integer division truncates the per-fragment
/// payload length to 0 and `fragment` would loop forever re-emitting
/// empty fragments without ever advancing `offset`.
const MIN_FRAGMENTABLE_MTU: usize = 13;

/// Splits `datagram` into RFC 4944 fragments no larger than `mtu`. Returns
/// the datagram unsplit (as a single "fragment") if it already fits.
pub fn fragment(datagram: &[u8], mtu: usize, tag: u16) -> Result<Vec<Vec<u8>>, CodecError> {
    if datagram.len() <= mtu {
        return Ok(vec![datagram.to_vec()]);
    }
    if mtu < MIN_FRAGMENTABLE_MTU {
        return Err(CodecError::InvalidHeader(format!(
            "mtu {mtu} too small to fragment a {}-byte datagram",
            datagram.len()
        )));
    }
    // RFC 4944's fragmentation header carries only an 11-bit Datagram_size
    // field (max 2047). A longer datagram would have its size silently
    // masked down, corrupting reassembly on the receiving end.
    if datagram.len() > 0x7FF {
        return Err(CodecError::InvalidHeader(format!(
            "{}-byte datagram exceeds the 2047-byte 6LoWPAN fragmentation limit",
            datagram.len()
        )));
    }
    let size = datagram.len() as u16;
    let mut frags = Vec::new();

    let first_payload_len = ((mtu - 4) / 8) * 8;
    let mut first = Vec::with_capacity(mtu);
    first.push(FRAG_FIRST | (((size >> 8) & 0x07) as u8));
    first.push((size & 0xFF) as u8);
    first.extend_from_slice(&tag.to_be_bytes());
    first.extend_from_slice(
        datagram
            .get(..first_payload_len)
            .expect("first_payload_len <= mtu < datagram.len(), checked above"),
    );
    frags.push(first);

    let payload_per_frag = ((mtu - 5) / 8) * 8;
    // Loop bound: offset strictly increases by payload_per_frag each pass,
    // which MIN_FRAGMENTABLE_MTU guarantees is nonzero, so this terminates.
    debug_assert!(
        payload_per_frag > 0,
        "payload_per_frag must be nonzero or this loop never advances"
    );
    let mut offset = first_payload_len;
    while offset < datagram.len() {
        let end = (offset + payload_per_frag).min(datagram.len());
        let mut frag = Vec::with_capacity(mtu);
        frag.push(FRAG_SUBSEQUENT | (((size >> 8) & 0x07) as u8));
        frag.push((size & 0xFF) as u8);
        frag.extend_from_slice(&tag.to_be_bytes());
        frag.push((offset / 8) as u8);
        frag.extend_from_slice(
            datagram
                .get(offset..end)
                .expect("end = min(offset + payload_per_frag, datagram.len())"),
        );
        frags.push(frag);
        offset = end;
    }
    Ok(frags)
}

struct ReassemblyState {
    buf: Vec<u8>,
    filled: Vec<bool>,
    // Insertion order among pending entries (newest = highest value) —
    // lets `feed` evict the oldest at capacity, so a flood of never-
    // completed fragments can only stall old reassemblies, not new ones.
    sequence: u64,
}

/// Caps concurrent in-flight datagrams so an attacker can't grow
/// `Reassembler`'s memory without bound by opening fragments under many
/// distinct tags and never completing any of them.
const MAX_PENDING_REASSEMBLIES: usize = 64;

/// Identifies one in-flight reassembly. RFC 4944 §5.3 keys reassembly by
/// source, destination, and tag — tag alone is a per-sender counter, so
/// two senders that both start at tag 0 (routine on a freshly-booted
/// mesh) would otherwise merge their fragments into one datagram.
type ReassemblyKey = (Option<L2Addr>, Option<L2Addr>, u16);

/// Reassembles fragments across possibly many in-flight datagrams,
/// tolerating out-of-order arrival.
#[derive(Default)]
pub struct Reassembler {
    pending: HashMap<ReassemblyKey, ReassemblyState>,
    next_sequence: u64,
}

impl Reassembler {
    /// Creates an empty reassembler with no in-flight datagrams.
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds one received fragment. Returns the full datagram once every
    /// fragment for its tag has arrived. `src_l2`/`dst_l2` should be the
    /// fragment's actual link-layer source/destination when known, since
    /// together with the tag they key reassembly state per sender pair.
    pub fn feed(
        &mut self,
        frag: &[u8],
        src_l2: Option<&L2Addr>,
        dst_l2: Option<&L2Addr>,
    ) -> Result<Option<Vec<u8>>, CodecError> {
        let (tag, size, offset_bytes, payload) = parse_fragment_header(frag)?;
        if payload.is_empty()
            || offset_bytes
                .checked_add(payload.len())
                .is_none_or(|end| end > size)
        {
            return Err(CodecError::InvalidHeader(
                "fragment payload empty or exceeds datagram size".into(),
            ));
        }
        let key: ReassemblyKey = (src_l2.copied(), dst_l2.copied(), tag);

        self.evict_oldest_if_at_capacity(&key);

        let sequence = self.next_sequence;
        self.next_sequence += 1;
        let state = self.pending.entry(key).or_insert_with(|| ReassemblyState {
            buf: vec![0u8; size],
            filled: vec![false; size],
            sequence,
        });
        if state.buf.len() != size {
            return Err(CodecError::InvalidHeader("fragment size mismatch".into()));
        }
        write_fragment(state, offset_bytes, payload)?;

        if state.filled.iter().all(|f| *f) {
            Ok(Some(
                self.pending
                    .remove(&key)
                    .expect("key was just looked up via entry() above and not removed since")
                    .buf,
            ))
        } else {
            Ok(None)
        }
    }

    /// Evicts the oldest in-flight reassembly if `key` is new and the
    /// table is already at [`MAX_PENDING_REASSEMBLIES`].
    fn evict_oldest_if_at_capacity(&mut self, key: &ReassemblyKey) {
        if self.pending.contains_key(key) || self.pending.len() < MAX_PENDING_REASSEMBLIES {
            return;
        }
        let oldest = self
            .pending
            .iter()
            .min_by_key(|(_, state)| state.sequence)
            .map(|(&key, _)| key);
        if let Some(oldest) = oldest {
            self.pending.remove(&oldest);
        }
    }
}

/// Parses a fragment header (RFC 4944 §5.3), returning `(tag, datagram
/// size, byte offset of `payload` within the reassembled datagram,
/// payload)`.
fn parse_fragment_header(frag: &[u8]) -> Result<(u16, usize, usize, &[u8]), CodecError> {
    let Some(&[b0, b1, b2, b3]) = frag.get(0..4) else {
        return Err(CodecError::Truncated);
    };
    let disp = b0 & 0xF8;
    let size = (((b0 & 0x07) as usize) << 8) | b1 as usize;
    let tag = u16::from_be_bytes([b2, b3]);

    if size == 0 {
        return Err(CodecError::InvalidHeader("zero-size fragment".into()));
    }

    let (offset_bytes, payload): (usize, &[u8]) = if disp == FRAG_FIRST {
        (0, frag.get(4..).expect("frag.len() >= 4, checked above"))
    } else if disp == FRAG_SUBSEQUENT {
        let Some(&offset_unit) = frag.get(4) else {
            return Err(CodecError::Truncated);
        };
        if offset_unit == 0 {
            return Err(CodecError::InvalidHeader(
                "subsequent fragment has zero offset".into(),
            ));
        }
        let payload = frag.get(5..).expect("frag.get(4) succeeded, so len >= 5");
        ((offset_unit as usize) * 8, payload)
    } else {
        return Err(CodecError::InvalidHeader("not a fragment header".into()));
    };

    Ok((tag, size, offset_bytes, payload))
}

/// Copies `payload` into `state` at `offset_bytes`, rejecting a fragment
/// that would overrun the datagram or overlap bytes already filled.
fn write_fragment(
    state: &mut ReassemblyState,
    offset_bytes: usize,
    payload: &[u8],
) -> Result<(), CodecError> {
    let end = offset_bytes + payload.len();
    if end > state.buf.len() {
        return Err(CodecError::InvalidHeader(
            "fragment exceeds datagram size".into(),
        ));
    }
    let filled_range = state
        .filled
        .get(offset_bytes..end)
        .expect("end <= state.buf.len() == state.filled.len(), checked above");
    if filled_range.iter().any(|f| *f) {
        return Err(CodecError::InvalidHeader("overlapping fragment".into()));
    }
    state
        .buf
        .get_mut(offset_bytes..end)
        .expect("end <= state.buf.len(), checked above")
        .copy_from_slice(payload);
    for f in state
        .filled
        .get_mut(offset_bytes..end)
        .expect("end <= state.filled.len(), checked above")
    {
        *f = true;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_header(traffic_class: u8, flow_label: u32, hop_limit: u8) -> Ipv6Header {
        Ipv6Header {
            traffic_class,
            flow_label,
            // Not UDP (17) on purpose: these tests exercise TF/FL/HLIM
            // compression with plain text payloads, not real UDP-shaped
            // bytes — a next_header of 17 would (correctly) route an
            // 8+ byte payload through NHC-UDP instead of inline. See
            // `udp_header()` below for the tests that actually want that.
            next_header: 6, // TCP, arbitrary
            hop_limit,
            src: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            dst: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
        }
    }

    fn no_contexts() -> AddressContexts {
        AddressContexts::new()
    }

    #[test]
    fn round_trips_fully_inline_header() {
        let header = sample_header(0x20, 0x12345, 42);
        let payload = b"hello 6lowpan";
        let compressed = compress(&header, payload, None, None, &no_contexts());
        let (decoded, rest) = decompress(&compressed, None, None, &no_contexts()).unwrap();
        assert_eq!(decoded, header);
        assert_eq!(rest.as_ref(), payload);
    }

    #[test]
    fn round_trips_fully_elided_fields() {
        let header = sample_header(0, 0, 64);
        let payload = b"x";
        let compressed = compress(&header, payload, None, None, &no_contexts());
        // TF elided (0 bytes) + HLIM elided (0 bytes) should beat the fully-inline case.
        let inline = compress(&sample_header(1, 1, 1), payload, None, None, &no_contexts());
        assert!(compressed.len() < inline.len());
        let (decoded, rest) = decompress(&compressed, None, None, &no_contexts()).unwrap();
        assert_eq!(decoded, header);
        assert_eq!(rest.as_ref(), payload);
    }

    #[test]
    fn elides_link_local_addresses_derived_from_l2() {
        let src_l2 = L2Addr::Extended([0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]);
        let dst_l2 = L2Addr::Short([0xbe, 0xef]);
        let header = Ipv6Header {
            traffic_class: 0,
            flow_label: 0,
            next_header: 6, // not UDP — see sample_header()'s comment
            hop_limit: 64,
            src: link_local_from_l2(&src_l2),
            dst: link_local_from_l2(&dst_l2),
        };
        let payload = b"link-local";
        let compressed = compress(
            &header,
            payload,
            Some(&src_l2),
            Some(&dst_l2),
            &no_contexts(),
        );
        // 2-byte IPHC base only — both addresses and TF/HLIM all elided.
        assert_eq!(compressed.len(), 2 + 1 + payload.len());
        let (decoded, rest) =
            decompress(&compressed, Some(&src_l2), Some(&dst_l2), &no_contexts()).unwrap();
        assert_eq!(decoded, header);
        assert_eq!(rest.as_ref(), payload);
    }

    #[test]
    fn elided_address_without_l2_context_is_an_error() {
        let src_l2 = L2Addr::Short([0x00, 0x01]);
        let header = Ipv6Header {
            traffic_class: 0,
            flow_label: 0,
            next_header: 17,
            hop_limit: 64,
            src: link_local_from_l2(&src_l2),
            dst: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
        };
        let compressed = compress(&header, b"", Some(&src_l2), None, &no_contexts());
        assert!(matches!(
            decompress(&compressed, None, None, &no_contexts()),
            Err(CodecError::InvalidHeader(_))
        ));
    }

    #[test]
    fn keeps_multicast_destinations_inline() {
        let header = Ipv6Header {
            traffic_class: 0,
            flow_label: 0,
            next_header: 17,
            hop_limit: 1,
            src: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            dst: Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1),
        };
        let compressed = compress(&header, b"m", None, None, &no_contexts());
        let (decoded, _) = decompress(&compressed, None, None, &no_contexts()).unwrap();
        assert_eq!(decoded.dst, header.dst);
        assert!(decoded.dst.is_multicast());
    }

    fn sample_context() -> (u8, AddressContext) {
        (
            3,
            AddressContext {
                prefix: [
                    0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
                ],
                len: 64,
            },
        )
    }

    fn context_table() -> AddressContexts {
        let (cid, ctx) = sample_context();
        let mut contexts = AddressContexts::new();
        contexts.set(cid, ctx);
        contexts
    }

    #[test]
    fn context_address_fully_elided_when_iid_matches_l2() {
        let (_, ctx) = sample_context();
        let l2 = L2Addr::Extended([0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]);
        let addr = merged_address(&ctx.prefix, ctx.len, iid_from_l2(&l2));
        let header = Ipv6Header {
            traffic_class: 0,
            flow_label: 0,
            next_header: 17,
            hop_limit: 64,
            src: addr,
            dst: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x99),
        };
        let contexts = context_table();
        let compressed = compress(&header, b"ctx", Some(&l2), None, &contexts);
        let (decoded, rest) = decompress(&compressed, Some(&l2), None, &contexts).unwrap();
        assert_eq!(decoded.src, addr);
        assert_eq!(rest.as_ref(), b"ctx");
    }

    #[test]
    fn context_address_compresses_to_16_bits_for_a_short_address_iid() {
        let (_, ctx) = sample_context();
        let short_l2 = L2Addr::Short([0x12, 0x34]);
        let addr = merged_address(&ctx.prefix, ctx.len, iid_from_l2(&short_l2));
        let header = Ipv6Header {
            traffic_class: 0,
            flow_label: 0,
            next_header: 6, // arbitrary non-UDP, keeps this test focused on addressing
            hop_limit: 64,
            src: addr,
            dst: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x99),
        };
        let contexts = context_table();
        // No L2 hint given for src on either side: the 16-bit inline form
        // must still round-trip without needing to derive an IID from L2.
        let compressed = compress(&header, b"", None, None, &contexts);
        let (decoded, _) = decompress(&compressed, None, None, &contexts).unwrap();
        assert_eq!(decoded.src, addr);
    }

    #[test]
    fn context_address_falls_back_to_64_bit_inline_iid() {
        let (_, ctx) = sample_context();
        let addr = merged_address(&ctx.prefix, ctx.len, [1, 2, 3, 4, 5, 6, 7, 8]);
        let header = Ipv6Header {
            traffic_class: 0,
            flow_label: 0,
            next_header: 6,
            hop_limit: 64,
            src: addr,
            dst: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x99),
        };
        let contexts = context_table();
        let compressed = compress(&header, b"", None, None, &contexts);
        let (decoded, _) = decompress(&compressed, None, None, &contexts).unwrap();
        assert_eq!(decoded.src, addr);
    }

    #[test]
    fn unspecified_source_elides_to_the_iphc_base_alone() {
        let header = Ipv6Header {
            traffic_class: 0,
            flow_label: 0,
            next_header: 6,
            hop_limit: 64,
            src: Ipv6Addr::UNSPECIFIED,
            dst: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x99),
        };
        let compressed = compress(&header, b"", None, None, &no_contexts());
        let (decoded, _) = decompress(&compressed, None, None, &no_contexts()).unwrap();
        assert_eq!(decoded.src, Ipv6Addr::UNSPECIFIED);
    }

    #[test]
    fn decompress_rejects_an_unregistered_context_id() {
        let (_, ctx) = sample_context();
        let addr = merged_address(&ctx.prefix, ctx.len, [1, 2, 3, 4, 5, 6, 7, 8]);
        let header = Ipv6Header {
            traffic_class: 0,
            flow_label: 0,
            next_header: 6,
            hop_limit: 64,
            src: addr,
            dst: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x99),
        };
        let compressed = compress(&header, b"", None, None, &context_table());
        // Decoding with an empty context table can't resolve CID 3.
        assert!(matches!(
            decompress(&compressed, None, None, &no_contexts()),
            Err(CodecError::InvalidHeader(_))
        ));
    }

    #[test]
    fn stateful_multicast_reserved_dam_modes_are_rejected() {
        let data = [0u8; 6];
        let mut idx = 0;
        assert!(matches!(
            parse_stateful_multicast(0b01, 0, &data, &mut idx, &no_contexts()),
            Err(CodecError::InvalidHeader(_))
        ));
    }

    #[test]
    fn stateful_multicast_round_trips_via_context() {
        let (cid, ctx) = sample_context();
        let mut contexts = AddressContexts::new();
        contexts.set(cid, ctx);
        let mut octets = [0u8; 16];
        octets[0] = 0xff;
        octets[1] = 0x35; // flags=3, scope=5
        octets[2] = 0x00; // RIID
        octets[3] = ctx.len;
        octets[4..12].copy_from_slice(&ctx.prefix[0..8]);
        octets[12..16].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        let header = Ipv6Header {
            traffic_class: 0,
            flow_label: 0,
            next_header: 17,
            hop_limit: 1,
            src: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            dst: Ipv6Addr::from(octets),
        };
        let compressed = compress(&header, b"m", None, None, &contexts);
        // Context-based multicast (6 inline bytes) plus a 1-byte payload
        // must beat sending a full 128-bit inline multicast address.
        assert!(compressed.len() < 20);
        let (decoded, _) = decompress(&compressed, None, None, &contexts).unwrap();
        assert_eq!(decoded.dst, header.dst);
    }

    #[test]
    fn stateless_multicast_compresses_to_the_shortest_matching_form() {
        let header = |dst: Ipv6Addr| Ipv6Header {
            traffic_class: 0,
            flow_label: 0,
            next_header: 6,
            hop_limit: 1,
            src: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            dst,
        };

        let addr_8 = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x00ab);
        let compressed_8 = compress(&header(addr_8), b"", None, None, &no_contexts());
        let (decoded_8, _) = decompress(&compressed_8, None, None, &no_contexts()).unwrap();
        assert_eq!(decoded_8.dst, addr_8);

        let addr_32 = Ipv6Addr::new(0xff15, 0, 0, 0, 0, 0, 0x00cd, 0xef01);
        let compressed_32 = compress(&header(addr_32), b"", None, None, &no_contexts());
        let (decoded_32, _) = decompress(&compressed_32, None, None, &no_contexts()).unwrap();
        assert_eq!(decoded_32.dst, addr_32);
        assert_eq!(compressed_32.len(), compressed_8.len() + 3);

        let addr_48 = Ipv6Addr::new(0xff15, 0, 0, 0, 0, 0x00cd, 0xef01, 0x2345);
        let compressed_48 = compress(&header(addr_48), b"", None, None, &no_contexts());
        let (decoded_48, _) = decompress(&compressed_48, None, None, &no_contexts()).unwrap();
        assert_eq!(decoded_48.dst, addr_48);
        assert_eq!(compressed_48.len(), compressed_32.len() + 2);

        // A multicast address matching none of the compressible patterns
        // (nonzero bits outside what any DAM mode elides) stays full inline.
        let addr_full = Ipv6Addr::new(0xff15, 0x1234, 0, 0, 0, 0x00cd, 0xef01, 0x2345);
        let compressed_full = compress(&header(addr_full), b"", None, None, &no_contexts());
        let (decoded_full, _) = decompress(&compressed_full, None, None, &no_contexts()).unwrap();
        assert_eq!(decoded_full.dst, addr_full);
        assert!(compressed_full.len() > compressed_48.len());
    }

    #[test]
    fn address_context_shorter_than_64_bits_zero_fills_the_remainder() {
        let ctx = AddressContext {
            prefix: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            len: 32, // covers only 2001:0db8::/32
        };
        let addr = merged_address(&ctx.prefix, ctx.len, [9, 9, 9, 9, 9, 9, 9, 9]);
        let octets = addr.octets();
        assert_eq!(&octets[0..4], &[0x20, 0x01, 0x0d, 0xb8]);
        assert_eq!(
            &octets[4..8],
            &[0, 0, 0, 0],
            "bits 32-63 aren't covered by /32, must be zero"
        );
        assert_eq!(&octets[8..16], &[9, 9, 9, 9, 9, 9, 9, 9]);
    }

    #[test]
    fn address_context_longer_than_64_bits_overrides_part_of_the_iid() {
        let mut prefix = [0u8; 16];
        prefix[0..8].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0]);
        prefix[8] = 0xaa; // covers 8 more bits into the IID region
        let ctx = AddressContext { prefix, len: 72 };
        let addr = merged_address(&ctx.prefix, ctx.len, [0xff, 1, 2, 3, 4, 5, 6, 7]);
        let octets = addr.octets();
        assert_eq!(
            octets[8], 0xaa,
            "context covers byte 8 (bits 64-71), must win over the inline IID"
        );
        assert_eq!(&octets[9..16], &[1, 2, 3, 4, 5, 6, 7]);
    }

    fn udp_payload(src_port: u16, dst_port: u16, checksum: u16, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&src_port.to_be_bytes());
        out.extend_from_slice(&dst_port.to_be_bytes());
        out.extend_from_slice(&((8 + data.len()) as u16).to_be_bytes());
        out.extend_from_slice(&checksum.to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    fn udp_header() -> Ipv6Header {
        Ipv6Header {
            traffic_class: 0,
            flow_label: 0,
            next_header: 17,
            hop_limit: 64,
            src: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            dst: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
        }
    }

    #[test]
    fn nhc_udp_round_trips_with_both_ports_fully_inline() {
        let header = udp_header();
        let udp = udp_payload(12345, 54321, 0xBEEF, b"coap");
        let compressed = compress(&header, &udp, None, None, &no_contexts());
        let (decoded, rest) = decompress(&compressed, None, None, &no_contexts()).unwrap();
        assert_eq!(decoded, header);
        assert_eq!(rest.as_ref(), udp);
    }

    #[test]
    fn nhc_udp_round_trips_with_destination_port_compressed_to_8_bits() {
        let header = udp_header();
        let udp = udp_payload(40000, 0xF0AB, 0x1234, b"x");
        let compressed = compress(&header, &udp, None, None, &no_contexts());
        // Dispatch byte follows the 2-byte IPHC base and two 16-byte inline addresses.
        assert_eq!(compressed.get(34).copied(), Some(0xF0 | 0b01));
        let (decoded, rest) = decompress(&compressed, None, None, &no_contexts()).unwrap();
        assert_eq!(decoded, header);
        assert_eq!(rest.as_ref(), udp);
    }

    #[test]
    fn nhc_udp_round_trips_with_source_port_compressed_to_8_bits() {
        let header = udp_header();
        let udp = udp_payload(0xF0CD, 8080, 0x1234, b"x");
        let compressed = compress(&header, &udp, None, None, &no_contexts());
        assert_eq!(compressed.get(34).copied(), Some(0xF0 | 0b10));
        let (decoded, rest) = decompress(&compressed, None, None, &no_contexts()).unwrap();
        assert_eq!(decoded, header);
        assert_eq!(rest.as_ref(), udp);
    }

    #[test]
    fn nhc_udp_round_trips_with_both_ports_compressed_to_4_bits() {
        let header = udp_header();
        let udp = udp_payload(0xF0B3, 0xF0BA, 0x1234, b"coap over both-compressed ports");
        let compressed = compress(&header, &udp, None, None, &no_contexts());
        assert_eq!(compressed.get(34).copied(), Some(0xF0 | 0b11));
        let (decoded, rest) = decompress(&compressed, None, None, &no_contexts()).unwrap();
        assert_eq!(decoded, header);
        assert_eq!(rest.as_ref(), udp);
    }

    #[test]
    fn compress_never_elides_the_udp_checksum() {
        let header = udp_header();
        let udp = udp_payload(1, 2, 0xABCD, b"");
        let compressed = compress(&header, &udp, None, None, &no_contexts());
        // Dispatch byte's C bit (bit index 2, value 0x04) must be clear.
        let dispatch = compressed.get(34).copied().unwrap();
        assert_eq!(dispatch & 0xF8, 0xF0, "must still be the UDP NHC dispatch");
        assert_eq!(dispatch & 0x04, 0, "checksum must not be elided");
    }

    #[test]
    fn internet_checksum_matches_rfc_1071s_worked_example() {
        // RFC 1071 §3: summing 0x0001 + 0xf203 + 0xf4f5 + 0xf6f7 (before
        // complementing) is 0xddf2, so the checksum (one's complement) is 0x220d.
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(internet_checksum(&data), 0x220d);
    }

    #[test]
    fn decompress_recomputes_an_elided_udp_checksum() {
        let header = udp_header();
        let src_port = 5683u16; // CoAP
        let dst_port = 5683u16;
        let payload = b"elided-checksum-payload";
        let expected_checksum = udp_checksum(&header, src_port, dst_port, payload);

        // Start from a real compressed frame (checksum inline, C=0), then
        // flip C and drop the 2 checksum bytes `compress` wrote right
        // after the ports — the exact shape a real elided-checksum peer
        // would send, without hand-rolling the whole IPHC base by hand.
        let mut frame = compress(
            &header,
            &udp_payload(src_port, dst_port, 0, payload),
            None,
            None,
            &no_contexts(),
        );
        // TF/HLIM are both elided for `udp_header()`, followed by two
        // 16-byte inline addresses, so LOWPAN_NHC starts at byte 34.
        let dispatch_idx = 34;
        let dispatch = frame
            .get(dispatch_idx)
            .copied()
            .expect("compress always writes at least the dispatch byte here");
        assert_eq!(
            dispatch & 0xF8,
            0xF0,
            "sanity: this is the UDP NHC dispatch"
        );
        if let Some(byte) = frame.get_mut(dispatch_idx) {
            *byte = dispatch | 0x04; // set C
        }
        // Ports are inline (P=00, 4 bytes) right after the dispatch byte;
        // the 2 checksum bytes immediately follow those.
        let checksum_at = dispatch_idx + 1 + 4;
        frame.drain(checksum_at..checksum_at + 2);

        let (decoded, rest) = decompress(&frame, None, None, &no_contexts()).unwrap();
        assert_eq!(decoded, header);
        let recovered_checksum = u16::from_be_bytes(
            rest.get(6..8)
                .and_then(|s| s.try_into().ok())
                .expect("reconstructed UDP header is always at least 8 bytes"),
        );
        assert_eq!(recovered_checksum, expected_checksum);
    }

    #[test]
    fn fragments_and_reassembles_in_order() {
        let datagram: Vec<u8> = (0..300u16).map(|i| (i % 256) as u8).collect();
        let frags = fragment(&datagram, 60, 0xABCD).unwrap();
        assert!(frags.len() > 1);

        let mut reasm = Reassembler::new();
        let mut result = None;
        for f in &frags {
            result = reasm.feed(f, None, None).unwrap();
        }
        assert_eq!(result.unwrap(), datagram);
    }

    #[test]
    fn fragments_and_reassembles_out_of_order() {
        let datagram: Vec<u8> = (0..200u16).map(|i| (i % 256) as u8).collect();
        let frags = fragment(&datagram, 50, 7).unwrap();

        let mut reasm = Reassembler::new();
        let mut result = None;
        for f in frags.iter().rev() {
            result = reasm.feed(f, None, None).unwrap();
        }
        assert_eq!(result.unwrap(), datagram);
    }

    #[test]
    fn fragments_from_different_sources_with_the_same_tag_do_not_merge() {
        let a: Vec<u8> = (0..200u16).map(|i| (i % 256) as u8).collect();
        let b: Vec<u8> = (0..200u16).map(|i| 255 - (i % 256) as u8).collect();
        let frags_a = fragment(&a, 50, 0).unwrap();
        let frags_b = fragment(&b, 50, 0).unwrap();

        let node_a = L2Addr::Short([0, 1]);
        let node_b = L2Addr::Short([0, 2]);

        let mut reasm = Reassembler::new();
        let mut result_a = None;
        let mut result_b = None;
        for (fa, fb) in frags_a.iter().zip(frags_b.iter()) {
            result_a = reasm.feed(fa, Some(&node_a), None).unwrap();
            result_b = reasm.feed(fb, Some(&node_b), None).unwrap();
        }

        assert_eq!(result_a.unwrap(), a);
        assert_eq!(result_b.unwrap(), b);
    }

    #[test]
    fn an_overlapping_fragment_is_rejected() {
        let datagram: Vec<u8> = (0..200u16).map(|i| (i % 256) as u8).collect();
        let frags = fragment(&datagram, 50, 1).unwrap();

        let mut reasm = Reassembler::new();
        let first = frags.first().unwrap();
        reasm.feed(first, None, None).unwrap();
        assert!(matches!(
            reasm.feed(first, None, None),
            Err(CodecError::InvalidHeader(_))
        ));
    }

    #[test]
    fn a_zero_size_fragment_is_rejected() {
        let mut reasm = Reassembler::new();
        assert!(matches!(
            reasm.feed(&[0xC0, 0x00, 0x12, 0x34], None, None),
            Err(CodecError::InvalidHeader(_))
        ));
    }

    #[test]
    fn small_datagram_is_not_fragmented() {
        let datagram = vec![1, 2, 3];
        let frags = fragment(&datagram, 100, 1).unwrap();
        assert_eq!(frags, vec![datagram]);
    }

    #[test]
    fn mtu_too_small_to_fragment_is_rejected_instead_of_looping_forever() {
        let datagram = vec![0u8; 300];
        assert!(matches!(
            fragment(&datagram, 12, 1),
            Err(CodecError::InvalidHeader(_))
        ));
    }

    #[test]
    fn reassembler_evicts_the_oldest_entry_at_capacity_instead_of_permanently_erroring() {
        let mut reasm = Reassembler::new();
        for tag in 0..MAX_PENDING_REASSEMBLIES as u16 {
            let frag = fragment(&[0u8; 100], 20, tag).unwrap();
            reasm.feed(frag.first().unwrap(), None, None).unwrap();
        }
        assert_eq!(reasm.pending.len(), MAX_PENDING_REASSEMBLIES);

        // At capacity, a new tag evicts the oldest pending entry (tag 0)
        // rather than being rejected outright.
        let overflow_frag = fragment(&[0u8; 100], 20, MAX_PENDING_REASSEMBLIES as u16).unwrap();
        reasm
            .feed(overflow_frag.first().unwrap(), None, None)
            .unwrap();
        assert_eq!(reasm.pending.len(), MAX_PENDING_REASSEMBLIES);
        assert!(!reasm.pending.contains_key(&(None, None, 0)));
    }

    fn plain_ext_header(inner_next: u8, options: &[u8]) -> Vec<u8> {
        assert_eq!(
            (2 + options.len()) % 8,
            0,
            "test fixture must already be padded"
        );
        let mut out = vec![inner_next, ((2 + options.len()) / 8 - 1) as u8];
        out.extend_from_slice(options);
        out
    }

    #[test]
    fn nhc_hop_by_hop_round_trips_and_chains_into_nhc_udp() {
        let header = Ipv6Header {
            traffic_class: 0,
            flow_label: 0,
            next_header: PROTO_HOP_BY_HOP,
            hop_limit: 1,
            src: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            dst: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
        };
        let hbh = plain_ext_header(17, &[0x01, 4, 0, 0, 0, 0]); // PadN(6)
        let udp = udp_payload(12345, 54321, 0xBEEF, b"coap");
        let mut payload = hbh.clone();
        payload.extend_from_slice(&udp);

        let compressed = compress(&header, &payload, None, None, &no_contexts());
        // Dispatch byte follows 2-byte IPHC base + two 16-byte inline addresses:
        // 1110 000 1 = 0xE1 (EID=0 Hop-by-Hop, NH=1 chained into NHC-UDP).
        assert_eq!(compressed.get(34).copied(), Some(0xE1));

        let (decoded, rest) = decompress(&compressed, None, None, &no_contexts()).unwrap();
        assert_eq!(decoded.next_header, PROTO_HOP_BY_HOP);
        assert_eq!(rest.get(..8).unwrap(), &hbh[..]);
        assert_eq!(rest.get(8..).unwrap(), &udp[..]);
    }

    #[test]
    fn nhc_destination_options_with_a_plain_inline_tail() {
        let header = Ipv6Header {
            traffic_class: 0,
            flow_label: 0,
            next_header: PROTO_DESTINATION_OPTIONS,
            hop_limit: 64,
            src: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            dst: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
        };
        let dstopts = plain_ext_header(6, &[0x01, 4, 0, 0, 0, 0]); // inner: TCP
        let mut payload = dstopts.clone();
        payload.extend_from_slice(b"tcp-ish");

        let compressed = compress(&header, &payload, None, None, &no_contexts());
        assert_eq!(
            compressed.get(34).copied(),
            Some(0xE0 | (EID_DESTINATION_OPTIONS << 1))
        );

        let (decoded, rest) = decompress(&compressed, None, None, &no_contexts()).unwrap();
        assert_eq!(decoded.next_header, PROTO_DESTINATION_OPTIONS);
        assert_eq!(rest.get(..8).unwrap(), &dstopts[..]);
        assert_eq!(rest.get(8..).unwrap(), b"tcp-ish");
    }

    #[test]
    fn nhc_decompress_restores_elided_trailing_padding() {
        // This crate's own compress() never elides trailing Pad1/PadN, so
        // build the envelope via compress() and then splice out the
        // padding by hand — the exact shape a peer that does elide it
        // would send — to verify decompress restores it independently.
        let header = Ipv6Header {
            traffic_class: 0,
            flow_label: 0,
            next_header: PROTO_HOP_BY_HOP,
            hop_limit: 64,
            src: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            dst: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
        };
        let hbh = plain_ext_header(6, &[0x01, 4, 0, 0, 0, 0]);
        let mut payload = hbh;
        payload.extend_from_slice(b"x");
        let mut compressed = compress(&header, &payload, None, None, &no_contexts());

        // Layout after 2-byte IPHC base + 32-byte inline addresses:
        // dispatch(1), inner-next(1), length(1, =6 PadN bytes), PadN(6).
        // Elide just the PadN -> length=0.
        let length_idx = 36;
        assert_eq!(compressed.get(length_idx).copied(), Some(6));
        *compressed.get_mut(length_idx).unwrap() = 0;
        compressed.drain(length_idx + 1..length_idx + 1 + 6);

        let (decoded, rest) = decompress(&compressed, None, None, &no_contexts()).unwrap();
        assert_eq!(decoded.next_header, PROTO_HOP_BY_HOP);
        // Reconstructed header must still be padded to 8 octets, with a
        // decompressor-supplied PadN restoring the elided bytes.
        assert_eq!(rest.first().copied(), Some(6)); // inner next header
        assert_eq!(rest.get(1).copied(), Some(0)); // HdrExtLen: (8/8)-1 = 0
        assert_eq!(rest.get(8..).unwrap(), b"x");
    }

    #[test]
    fn nhc_rejects_a_reserved_extension_header_eid() {
        // Dispatch 0xEA = 1110 101 0 (EID=5, reserved).
        let data = [0xEA, 0, 0, 0, 0, 0, 0, 0];
        let mut idx = 0;
        assert!(matches!(
            NextHeaderField::read(1, &data, &mut idx),
            Err(CodecError::InvalidHeader(_))
        ));
    }

    #[test]
    fn nhc_decompress_handles_a_two_layer_chain_compress_never_emits() {
        // Hand-built chain: Hop-by-Hop (EID=0, NH=1) -> Destination Options
        // (EID=3, NH=1) -> NHC-UDP, exercising decompress's general chain
        // even though this crate's own compress() only ever emits one
        // ext-header layer before handing off to UDP/inline. Drives
        // NextHeaderField directly (a private, same-module item) so the
        // test doesn't also have to hand-pack a correct IPHC base.
        let header = Ipv6Header {
            traffic_class: 0,
            flow_label: 0,
            next_header: 0,
            hop_limit: 64,
            src: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            dst: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
        };
        let mut data = vec![
            0xE1, // Hop-by-Hop, NH=1 (chained)
            0,    // Length=0 (no options)
            0xE7, // Destination Options, NH=1 (chained)
            0,    // Length=0
            0xF0, // NHC-UDP, ports both-inline, checksum inline
        ];
        data.extend_from_slice(&1234u16.to_be_bytes());
        data.extend_from_slice(&5678u16.to_be_bytes());
        data.extend_from_slice(&0xBEEFu16.to_be_bytes());
        data.extend_from_slice(b"payload");

        let mut idx = 0;
        let field = NextHeaderField::read(1, &data, &mut idx).unwrap();
        assert_eq!(idx, 5 + 6); // 2 ext-header layers (2 bytes each) + UDP NHC (6 bytes)
        let (next_header, rest) = field.finish(&data, idx, &header).unwrap();

        assert_eq!(next_header, PROTO_HOP_BY_HOP);
        // Hop-by-Hop(8) + Destination Options(8) + UDP(8) + "payload"(7).
        assert_eq!(rest.len(), 8 + 8 + 8 + 7);
        assert_eq!(rest.first().copied(), Some(PROTO_DESTINATION_OPTIONS));
        assert_eq!(rest.get(8).copied(), Some(17)); // UDP
        assert_eq!(rest.get(16..18).unwrap(), &1234u16.to_be_bytes());
        assert_eq!(rest.get(18..20).unwrap(), &5678u16.to_be_bytes());
        assert_eq!(rest.get(24..).unwrap(), b"payload");
    }

    #[test]
    fn tf00_encodes_ecn_in_top_bits_per_rfc6282() {
        let header = sample_header(0b1010_1011, 0x12345, 64);
        let compressed = compress(&header, b"hi", None, None, &no_contexts());
        // Byte 2 is TF=00 Traffic Class: ECN(2 MSB = 11) | DSCP(6 LSB = 101010) = 0b1110_1010.
        assert_eq!(compressed.get(2).copied(), Some(0b1110_1010));
        let (decoded, rest) = decompress(&compressed, None, None, &no_contexts()).unwrap();
        assert_eq!(decoded, header);
        assert_eq!(rest.as_ref(), b"hi");
    }

    #[test]
    fn nhc_udp_rejects_oversized_payload_without_panicking() {
        let mut frame = vec![0x7E, 0x00, 0xF0, 0x12, 0x34, 0x56, 0x78];
        frame.resize(frame.len() + 65_530, 0xAA);
        assert!(decompress(&frame, None, None, &no_contexts()).is_err());
    }

    #[test]
    fn reassembler_does_not_evict_on_malformed_fragment() {
        let mut r = Reassembler::new();
        for tag in 0..MAX_PENDING_REASSEMBLIES {
            let mut frag = vec![0xC0, 20, (tag >> 8) as u8, tag as u8];
            frag.extend_from_slice(&[1u8; 8]);
            assert!(r.feed(&frag, None, None).unwrap().is_none());
        }
        // Oversized fragment (offset 24 > datagram size 20) must not evict any slot.
        let bad = [0xE0, 20, 0x99, 0x99, 3, 0xAA];
        assert!(r.feed(&bad, None, None).is_err());
        assert_eq!(r.pending.len(), MAX_PENDING_REASSEMBLIES);
    }

    #[test]
    fn nhc_fragment_header_decompressed_without_length_byte() {
        // IPHC: TF=11 (elided), NH=1 (NHC), HL=01 (1), SAM=11, DAM=11 -> 0x7D, 0x33
        // NHC Frag (EID=2 -> 0b1110_0100 = 0xE4): NH=0 (inline next=59 NoNext), next=59, res=0, off_flags=0x00,0x01, id=0x11223344
        let frame = [
            0x7D, 0x33, 0xE4, 59, 0x00, 0x00, 0x01, 0x11, 0x22, 0x33, 0x44, 0xAA,
        ];
        let l2 = L2Addr::Short([0x12, 0x34]);
        let (hdr, rest) = decompress(&frame, Some(&l2), Some(&l2), &no_contexts()).unwrap();
        assert_eq!(hdr.next_header, 44);
        assert_eq!(
            rest.as_ref(),
            &[59, 0x00, 0x00, 0x01, 0x11, 0x22, 0x33, 0x44, 0xAA]
        );
    }

    #[test]
    fn compress_with_options_elides_udp_checksum_and_decompress_recomputes_it() {
        let l2 = L2Addr::Short([0x12, 0x34]);
        let hdr = Ipv6Header {
            traffic_class: 0,
            flow_label: 0,
            next_header: 17,
            hop_limit: 64,
            src: link_local_from_l2(&l2),
            dst: link_local_from_l2(&l2),
        };
        let app = b"elide";
        let udp_len = (8 + app.len()) as u16;
        let expected_cksum = udp_checksum(&hdr, 0xF0B1, 0xF0B2, app);
        let mut udp = Vec::new();
        udp.extend_from_slice(&0xF0B1u16.to_be_bytes());
        udp.extend_from_slice(&0xF0B2u16.to_be_bytes());
        udp.extend_from_slice(&udp_len.to_be_bytes());
        udp.extend_from_slice(&expected_cksum.to_be_bytes());
        udp.extend_from_slice(app);

        let compressed = compress_with_options(
            &hdr,
            &udp,
            Some(&l2),
            Some(&l2),
            &no_contexts(),
            CompressOptions {
                elide_udp_checksum: true,
            },
        );
        let with_cksum = compress(&hdr, &udp, Some(&l2), Some(&l2), &no_contexts());
        assert_eq!(compressed.len() + 2, with_cksum.len());

        let (dec_hdr, dec_payload) =
            decompress(&compressed, Some(&l2), Some(&l2), &no_contexts()).unwrap();
        assert_eq!(dec_hdr, hdr);
        assert_eq!(dec_payload.as_ref(), udp.as_slice());
    }

    #[test]
    fn compress_chains_multiple_extension_headers_and_udp() {
        let l2 = L2Addr::Short([0xAA, 0xBB]);
        let hdr = Ipv6Header {
            traffic_class: 0,
            flow_label: 0,
            next_header: PROTO_HOP_BY_HOP,
            hop_limit: 64,
            src: link_local_from_l2(&l2),
            dst: link_local_from_l2(&l2),
        };
        // Hop-by-Hop (next=60, len=0 -> 8B) + DestOpts (next=17, len=0 -> 8B) + UDP
        let mut payload = vec![
            PROTO_DESTINATION_OPTIONS,
            0,
            0x01,
            0x04,
            0,
            0,
            0,
            0,
            17,
            0,
            0x01,
            0x04,
            0,
            0,
            0,
            0,
        ];
        payload.extend_from_slice(&0xF0B1u16.to_be_bytes());
        payload.extend_from_slice(&0xF0B2u16.to_be_bytes());
        payload.extend_from_slice(&10u16.to_be_bytes());
        payload.extend_from_slice(&0x1234u16.to_be_bytes());
        payload.extend_from_slice(b"ok");

        let wire = compress(&hdr, &payload, Some(&l2), Some(&l2), &no_contexts());
        // Both extension headers and UDP are compressed (shorter than raw payload + 2 IPHC bytes).
        assert!(wire.len() < payload.len());
        let (dec_hdr, dec_payload) =
            decompress(&wire, Some(&l2), Some(&l2), &no_contexts()).unwrap();
        assert_eq!(dec_hdr, hdr);
        assert_eq!(dec_payload.as_ref(), payload.as_slice());
    }

    #[test]
    fn long_extension_header_chains_round_trip() {
        let udp = [0xF0, 0xB1, 0xF0, 0xB2, 0, 10, 0x12, 0x34, b'o', b'k'];
        for count in 1..=MAX_NHC_EXT_HEADERS + 2 {
            let mut hdr = sample_header(0, 0, 64);
            hdr.next_header = PROTO_DESTINATION_OPTIONS;
            let mut payload = Vec::new();
            for n in 1..=count {
                let next = if n == count {
                    17
                } else {
                    PROTO_DESTINATION_OPTIONS
                };
                payload.extend(plain_ext_header(next, &[0x01, 0x04, 0, 0, 0, 0]));
            }
            payload.extend_from_slice(&udp);

            let wire = compress(&hdr, &payload, None, None, &no_contexts());
            let (dec_hdr, dec_payload) = decompress(&wire, None, None, &no_contexts())
                .unwrap_or_else(|err| unreachable!("{count} headers: {err}"));
            assert_eq!(dec_hdr, hdr, "{count} headers");
            assert_eq!(dec_payload.as_ref(), payload.as_slice(), "{count} headers");
        }
    }

    #[test]
    fn eid7_nested_ipv6_round_trips_and_enforces_depth_bound() {
        let l2 = L2Addr::Short([0x01, 0x02]);
        let inner_hdr = Ipv6Header {
            traffic_class: 0,
            flow_label: 0,
            next_header: 59,
            hop_limit: 64,
            src: link_local_from_l2(&l2),
            dst: link_local_from_l2(&l2),
        };
        let inner_body = b"tunneled";
        let mut inner_pkt = serialize_ipv6_header(&inner_hdr, inner_body.len())
            .unwrap()
            .to_vec();
        inner_pkt.extend_from_slice(inner_body);

        let outer_hdr = Ipv6Header {
            traffic_class: 0,
            flow_label: 0,
            next_header: PROTO_IPV6,
            hop_limit: 64,
            src: link_local_from_l2(&l2),
            dst: link_local_from_l2(&l2),
        };
        let wire = compress(&outer_hdr, &inner_pkt, Some(&l2), Some(&l2), &no_contexts());
        assert!(wire.len() < 40 + inner_pkt.len());
        let (dec_hdr, dec_payload) =
            decompress(&wire, Some(&l2), Some(&l2), &no_contexts()).unwrap();
        assert_eq!(dec_hdr, outer_hdr);
        assert_eq!(dec_payload.as_ref(), inner_pkt.as_slice());

        // Construct a chain exceeding MAX_IPV6_NESTING and verify clean rejection.
        let mut deep = vec![0x7Eu8, 0x33, 0xEE];
        for _ in 0..=MAX_IPV6_NESTING {
            deep.extend_from_slice(&[0x7Eu8, 0x33, 0xEE]);
        }
        deep.extend_from_slice(&[0x7Au8, 0x33, 59]);
        assert!(decompress(&deep, Some(&l2), Some(&l2), &no_contexts()).is_err());
    }
}
