//! RFC 6282 IPv6 header compression (IPHC) and RFC 4944 fragmentation, over
//! an [`Ieee802154Radio`](crate::ieee802154::Ieee802154Radio).
//!
//! Scope: address compression covers both the stateless (link-local,
//! derived from the L2 address) and stateful (RFC 6282 §3.1.2,
//! [`AddressContext`]) forms, the latter limited to the common /64
//! prefix split; next-header compression (LOWPAN_NHC, RFC 6282 §4.3)
//! covers UDP (§4.3.3) only, not the IPv6 extension headers §4.2 also
//! defines LOWPAN_NHC forms for (Hop-by-Hop Options, Routing, Fragment,
//! Destination Options, Mobility) — rare in a constrained 802.15.4 mesh,
//! where UDP (often carrying CoAP) is the traffic that actually
//! benefits. Full 128-bit inline address and plain inline next-header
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
/// shared out-of-band (e.g. via RFC 6775 6LoWPAN-ND) that lets an
/// address's network portion be elided by reference instead of carried
/// inline or derived from the link-local prefix. This crate only
/// supports the common case of an exactly 64-bit (/64) prefix — the
/// same network/interface-identifier split link-local compression
/// already assumes, and what RFC 6775 6LoWPAN-ND contexts use in
/// practice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddressContext {
    /// The context's network prefix; only the first 8 bytes (a /64) matter.
    pub prefix: [u8; 8],
}

impl AddressContext {
    fn matches(&self, addr: &Ipv6Addr) -> bool {
        addr.octets().get(..8) == Some(&self.prefix[..])
    }

    fn address_with_iid(&self, iid: [u8; 8]) -> Ipv6Addr {
        let mut octets = [0u8; 16];
        if let Some(dst) = octets.get_mut(..8) {
            dst.copy_from_slice(&self.prefix);
        }
        if let Some(dst) = octets.get_mut(8..16) {
            dst.copy_from_slice(&iid);
        }
        Ipv6Addr::from(octets)
    }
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

    /// The first `(cid, context)` whose prefix matches `addr`'s upper 64
    /// bits, if any — lets [`compress`] pick a context automatically
    /// instead of the caller naming one explicitly per address.
    fn find(&self, addr: &Ipv6Addr) -> Option<(u8, AddressContext)> {
        self.0.iter().enumerate().find_map(|(cid, slot)| {
            let ctx = (*slot)?;
            ctx.matches(addr).then_some((cid as u8, ctx))
        })
    }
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
/// `(mode, elided)`. Unchanged from before context support existed —
/// [`encode_unicast`] tries [`AddressContexts::find`] first and only
/// falls back to this.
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
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        let word = u16::from_be_bytes(
            chunk
                .try_into()
                .expect("chunks_exact(2) always yields 2-byte slices"),
        );
        sum += u32::from(word);
    }
    if let [last] = *chunks.remainder() {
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
fn nhc_udp(payload: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    let udp_header = payload.get(..8)?;
    let src_port = u16::from_be_bytes(udp_header.get(0..2)?.try_into().ok()?);
    let dst_port = u16::from_be_bytes(udp_header.get(2..4)?.try_into().ok()?);
    let checksum = udp_header.get(6..8)?;
    let udp_payload = payload.get(8..)?;

    let (p, port_bytes) = compress_ports(src_port, dst_port);
    let mut nhc = Vec::with_capacity(1 + port_bytes.len() + 2);
    nhc.push(0xF0 | p); // 11110, C=0, P
    nhc.extend_from_slice(&port_bytes);
    nhc.extend_from_slice(checksum);
    Some((nhc, udp_payload))
}

/// The Next Header field's decoded form — either a plain inline value,
/// or (RFC 6282 §4.3.3) LOWPAN_NHC UDP, whose ports (and checksum, when
/// not elided) sit in the wire position right after `HLIM`, before the
/// addresses — see [`nhc_udp`]. Resolving the rest (the trailing UDP
/// payload, and — only if elided — recomputing the checksum, which
/// needs the now-fully-resolved addresses) happens after the addresses
/// are parsed; see [`NextHeaderField::finish`].
enum NextHeaderField {
    Inline(u8),
    Udp {
        src_port: u16,
        dst_port: u16,
        checksum: Option<u16>,
    },
}

impl NextHeaderField {
    /// Reads the Next Header field from its wire position (right after
    /// `HLIM`, before the addresses): either the plain inline byte
    /// (`nh == 0`), or a LOWPAN_NHC dispatch byte and whatever it says
    /// follows (`nh == 1`) — UDP's ports/checksum for this crate's one
    /// supported NHC form, rejecting the IPv6-extension-header forms
    /// RFC 6282 §4.2 also defines (see the module doc for why).
    fn read(nh: u8, data: &[u8], idx: &mut usize) -> Result<Self, CodecError> {
        if nh == 0 {
            let &v = data.get(*idx).ok_or(CodecError::Truncated)?;
            *idx += 1;
            return Ok(Self::Inline(v));
        }
        let &dispatch = data.get(*idx).ok_or(CodecError::Truncated)?;
        *idx += 1;
        if dispatch & 0xF8 == 0xE0 {
            return Err(CodecError::InvalidHeader(
                "IPv6 extension header NHC compression not supported".into(),
            ));
        }
        if dispatch & 0xF8 != 0xF0 {
            return Err(CodecError::InvalidHeader(
                "unrecognized LOWPAN_NHC dispatch".into(),
            ));
        }
        let checksum_elided = (dispatch >> 2) & 1 == 1;
        let p = dispatch & 0b11;
        let (src_port, dst_port) = decompress_ports(p, data, idx)?;
        let checksum = if checksum_elided {
            None
        } else {
            Some(read_u16(data, idx)?)
        };
        Ok(Self::Udp {
            src_port,
            dst_port,
            checksum,
        })
    }

    /// Once the addresses are known (`header`, with `next_header`
    /// unused so far — safe to fill in provisionally), resolves the
    /// real `next_header` value and the trailing payload: for
    /// `Inline`, `data[idx..]` unchanged; for `Udp`, a reconstructed
    /// plain 8-byte UDP header (recomputing the checksum via
    /// [`udp_checksum`] if it was elided) followed by the UDP payload
    /// data, so nothing downstream needs to know NHC was involved.
    fn finish<'a>(
        self,
        data: &'a [u8],
        idx: usize,
        header: &Ipv6Header,
    ) -> Result<(u8, std::borrow::Cow<'a, [u8]>), CodecError> {
        match self {
            Self::Inline(v) => {
                let rest = data
                    .get(idx..)
                    .expect("idx <= data.len(), checked by the caller");
                Ok((v, std::borrow::Cow::Borrowed(rest)))
            }
            Self::Udp {
                src_port,
                dst_port,
                checksum,
            } => {
                let udp_payload = data.get(idx..).ok_or(CodecError::Truncated)?;
                let checksum = match checksum {
                    Some(c) => c,
                    None => udp_checksum(header, src_port, dst_port, udp_payload),
                };
                let mut body = Vec::with_capacity(8 + udp_payload.len());
                body.extend_from_slice(&src_port.to_be_bytes());
                body.extend_from_slice(&dst_port.to_be_bytes());
                body.extend_from_slice(&((8 + udp_payload.len()) as u16).to_be_bytes());
                body.extend_from_slice(&checksum.to_be_bytes());
                body.extend_from_slice(udp_payload);
                Ok((17, std::borrow::Cow::Owned(body)))
            }
        }
    }
}

/// One unicast address's chosen wire encoding — `stateful` is the
/// SAC/DAC bit, `mode` the 2-bit SAM/DAM, `context_id` the CID to
/// record in the extension byte (only meaningful when `stateful`), and
/// `inline` whatever bytes must follow in the message body.
struct UnicastEncoding {
    stateful: bool,
    mode: u8,
    context_id: Option<u8>,
    inline: Vec<u8>,
}

/// Chooses how to encode a unicast `addr` (source, or a non-multicast
/// destination): context-based (RFC 6282 §3.1.2) if `contexts` has a
/// matching prefix, else the pre-existing stateless (link-local)
/// scheme. `unspecified_allowed` opts into RFC 6282 §3.1.1's SAC=1
/// SAM=00 "the unspecified address `::`" special case — true for a
/// source address, false for a destination (`DAM=00` with `DAC=1` is
/// reserved there, not `::`).
fn encode_unicast(
    addr: &Ipv6Addr,
    l2: Option<&L2Addr>,
    contexts: &AddressContexts,
    unspecified_allowed: bool,
) -> UnicastEncoding {
    if unspecified_allowed && *addr == Ipv6Addr::UNSPECIFIED {
        return UnicastEncoding {
            stateful: true,
            mode: 0b00,
            context_id: None,
            inline: Vec::new(),
        };
    }

    if let Some((cid, _)) = contexts.find(addr) {
        let iid = addr_iid(addr);
        if let Some(l2) = l2
            && iid == iid_from_l2(l2)
        {
            return UnicastEncoding {
                stateful: true,
                mode: 0b11,
                context_id: Some(cid),
                inline: Vec::new(),
            };
        }
        if let Some(short) = short_iid_form(iid) {
            return UnicastEncoding {
                stateful: true,
                mode: 0b10,
                context_id: Some(cid),
                inline: short.to_vec(),
            };
        }
        return UnicastEncoding {
            stateful: true,
            mode: 0b01,
            context_id: Some(cid),
            inline: iid.to_vec(),
        };
    }

    let (mode, elided) = addr_mode(addr, l2);
    UnicastEncoding {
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

/// Compresses `header` per RFC 6282 IPHC and appends `payload` — NHC-UDP
/// compressed first if applicable (RFC 6282 §4.3.3).
pub fn compress(
    header: &Ipv6Header,
    payload: &[u8],
    src_l2: Option<&L2Addr>,
    dst_l2: Option<&L2Addr>,
    contexts: &AddressContexts,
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

    let nhc = (header.next_header == 17)
        .then(|| nhc_udp(payload))
        .flatten();
    let nh = u8::from(nhc.is_some());
    let byte0 = 0x60 | (tf << 3) | (nh << 2) | hlim;

    let is_multicast = header.dst.is_multicast();
    let src = encode_unicast(&header.src, src_l2, contexts, true);
    let dst = if is_multicast {
        UnicastEncoding {
            stateful: false,
            mode: 0b00,
            context_id: None,
            inline: header.dst.octets().to_vec(),
        }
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
        out.push(header.traffic_class);
        let fl = header.flow_label & 0x000F_FFFF;
        out.push(((fl >> 16) & 0x0F) as u8);
        out.push(((fl >> 8) & 0xFF) as u8);
        out.push((fl & 0xFF) as u8);
    }
    if hlim_inline {
        out.push(header.hop_limit);
    }
    // Next Header, inline or LOWPAN_NHC — either way this is its wire
    // position: right after HLIM, before the addresses (RFC 6282
    // compresses the field in place, it doesn't relocate it).
    match &nhc {
        Some((nhc_bytes, _)) => out.extend_from_slice(nhc_bytes),
        None => out.push(header.next_header),
    }
    out.extend_from_slice(&src.inline);
    out.extend_from_slice(&dst.inline);

    match nhc {
        Some((_, udp_payload)) => out.extend_from_slice(udp_payload),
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
            let Some(&[tc, b1, b2, b3]) = data.get(*idx..*idx + 4) else {
                return Err(CodecError::Truncated);
            };
            let fl = ((b1 as u32 & 0x0F) << 16) | ((b2 as u32) << 8) | (b3 as u32);
            *idx += 4;
            Ok((tc, fl))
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

/// Parses a stateless (`SAC`/`DAC` = 0) unicast address — the
/// pre-existing behavior, unchanged.
fn parse_stateless_addr(
    mode: u8,
    data: &[u8],
    idx: &mut usize,
    l2: Option<&L2Addr>,
) -> Result<Ipv6Addr, CodecError> {
    match mode {
        0b00 => read_inline_addr(data, idx),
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
    Ok(context.address_with_iid(iid))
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
    let hop_limit = parse_hop_limit(d.hlim_mode, data, &mut idx)?;

    // Next Header, inline or LOWPAN_NHC: its wire position is right
    // here, before the addresses — see `NextHeaderField`'s doc for why
    // resolving it fully (in particular, a UDP checksum RFC 6282's `C=1`
    // elided) has to wait until the addresses below are known.
    let next_header_field = NextHeaderField::read(d.nh, data, &mut idx)?;

    let (src, dst) = parse_decompress_addresses(
        &d, data, &mut idx, src_cid, dst_cid, src_l2, dst_l2, contexts,
    )?;
    debug_assert!(
        idx <= data.len(),
        "parsed index must stay within the input slice"
    );

    // `next_header` filled in provisionally — `finish` below returns the
    // real value (17 for the `Udp` case), and doesn't otherwise read
    // this field, so the placeholder never leaks into the result.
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
    Ok((header, rest))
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
    if d.m == 1 && d.dac == 1 {
        return Err(CodecError::InvalidHeader(
            "stateful (context-based) multicast address compression not supported".into(),
        ));
    }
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
        if d.dam != 0b00 {
            return Err(CodecError::InvalidHeader(
                "unsupported multicast DAM mode".into(),
            ));
        }
        read_inline_addr(data, idx)?
    } else if d.dac == 0 {
        parse_stateless_addr(d.dam, data, idx, dst_l2)?
    } else {
        parse_stateful_addr(d.dam, dst_cid, data, idx, dst_l2, contexts, false)?
    };
    Ok((src, dst))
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
                prefix: [0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00],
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
        let addr = ctx.address_with_iid(iid_from_l2(&l2));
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
        let addr = ctx.address_with_iid(iid_from_l2(&short_l2));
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
        let addr = ctx.address_with_iid([1, 2, 3, 4, 5, 6, 7, 8]);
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
        let addr = ctx.address_with_iid([1, 2, 3, 4, 5, 6, 7, 8]);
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
    fn stateful_multicast_is_rejected_as_unsupported() {
        // M=1, DAC=1: byte1 = 0b0_0_00_1_1_00 (CID=0,SAC=0,SAM=00,M=1,DAC=1,DAM=00).
        let data = [0x7A, 0b0000_1100, 0, 6, 0, 0, 0, 0];
        assert!(matches!(
            decompress(&data, None, None, &no_contexts()),
            Err(CodecError::InvalidHeader(_))
        ));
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
        // Dispatch byte immediately after the 2-byte IPHC base (no CID
        // extension, TF/HLIM elided by udp_header()'s all-default fields
        // — this test only cares that P encoded to 01).
        assert_eq!(compressed.get(2).copied(), Some(0xF0 | 0b01));
        let (decoded, rest) = decompress(&compressed, None, None, &no_contexts()).unwrap();
        assert_eq!(decoded, header);
        assert_eq!(rest.as_ref(), udp);
    }

    #[test]
    fn nhc_udp_round_trips_with_source_port_compressed_to_8_bits() {
        let header = udp_header();
        let udp = udp_payload(0xF0CD, 8080, 0x1234, b"x");
        let compressed = compress(&header, &udp, None, None, &no_contexts());
        assert_eq!(compressed.get(2).copied(), Some(0xF0 | 0b10));
        let (decoded, rest) = decompress(&compressed, None, None, &no_contexts()).unwrap();
        assert_eq!(decoded, header);
        assert_eq!(rest.as_ref(), udp);
    }

    #[test]
    fn nhc_udp_round_trips_with_both_ports_compressed_to_4_bits() {
        let header = udp_header();
        let udp = udp_payload(0xF0B3, 0xF0BA, 0x1234, b"coap over both-compressed ports");
        let compressed = compress(&header, &udp, None, None, &no_contexts());
        assert_eq!(compressed.get(2).copied(), Some(0xF0 | 0b11));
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
        let dispatch = compressed.get(2).copied().unwrap();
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
        // TF/HLIM are both elided for `udp_header()` and no context/CID
        // is in play, so the NHC dispatch byte is right after the 2-byte
        // IPHC base.
        let dispatch_idx = 2;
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
}
