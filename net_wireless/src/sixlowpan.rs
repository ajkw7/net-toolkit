//! RFC 6282 IPv6 header compression (IPHC) and RFC 4944 fragmentation, over
//! an [`Ieee802154Radio`](crate::ieee802154::Ieee802154Radio).
//!
//! Scope: stateless compression only (no address-context extension), no
//! next-header compression (NHC — next header is always carried inline), and
//! address elision only for the link-local form the spec actually defines
//! for stateless (SAC=0) elided addresses — full 128-bit inline is always
//! available as a fallback, so this never fails to represent a valid header.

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

fn addr_mode(addr: &Ipv6Addr, l2: Option<&L2Addr>) -> (u8, bool) {
    if let Some(l2) = l2
        && *addr == link_local_from_l2(l2)
    {
        return (0b11, true);
    }
    (0b00, false)
}

/// Compresses `header` per RFC 6282 IPHC and appends `payload`.
pub fn compress(
    header: &Ipv6Header,
    payload: &[u8],
    src_l2: Option<&L2Addr>,
    dst_l2: Option<&L2Addr>,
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
    let byte0 = 0x60 | (tf << 3) | hlim;

    let is_multicast = header.dst.is_multicast();
    let (sam, src_elided) = addr_mode(&header.src, src_l2);
    let (dam, dst_elided) = if is_multicast {
        (0b00, false)
    } else {
        addr_mode(&header.dst, dst_l2)
    };
    let m = u8::from(is_multicast);
    let byte1 = (sam << 4) | (m << 3) | dam;

    out.push(byte0);
    out.push(byte1);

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
    out.push(header.next_header);
    if !src_elided {
        out.extend_from_slice(&header.src.octets());
    }
    if !dst_elided {
        out.extend_from_slice(&header.dst.octets());
    }
    out.extend_from_slice(payload);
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
            if data.len() < *idx + 4 {
                return Err(CodecError::Truncated);
            }
            let tc = data[*idx];
            let fl = ((data[*idx + 1] as u32 & 0x0F) << 16)
                | ((data[*idx + 2] as u32) << 8)
                | (data[*idx + 3] as u32);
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
            if data.len() < *idx + 1 {
                return Err(CodecError::Truncated);
            }
            let v = data[*idx];
            *idx += 1;
            Ok(v)
        }
    }
}

fn read_inline_addr(data: &[u8], idx: &mut usize) -> Result<Ipv6Addr, CodecError> {
    if data.len() < *idx + 16 {
        return Err(CodecError::Truncated);
    }
    let octets: [u8; 16] = data[*idx..*idx + 16]
        .try_into()
        .expect("length checked against *idx + 16 immediately above");
    *idx += 16;
    Ok(Ipv6Addr::from(octets))
}

fn parse_src_addr(
    sam: u8,
    data: &[u8],
    idx: &mut usize,
    src_l2: Option<&L2Addr>,
) -> Result<Ipv6Addr, CodecError> {
    match sam {
        0b00 => read_inline_addr(data, idx),
        0b11 => {
            let l2 = src_l2.ok_or_else(|| {
                CodecError::InvalidHeader("elided source needs an L2 address".into())
            })?;
            Ok(link_local_from_l2(l2))
        }
        _ => Err(CodecError::InvalidHeader("unsupported SAM mode".into())),
    }
}

fn parse_dst_addr(
    m: u8,
    dam: u8,
    data: &[u8],
    idx: &mut usize,
    dst_l2: Option<&L2Addr>,
) -> Result<Ipv6Addr, CodecError> {
    if m == 1 {
        if dam != 0b00 {
            return Err(CodecError::InvalidHeader(
                "unsupported multicast DAM mode".into(),
            ));
        }
        return read_inline_addr(data, idx);
    }
    match dam {
        0b00 => read_inline_addr(data, idx),
        0b11 => {
            let l2 = dst_l2.ok_or_else(|| {
                CodecError::InvalidHeader("elided destination needs an L2 address".into())
            })?;
            Ok(link_local_from_l2(l2))
        }
        _ => Err(CodecError::InvalidHeader("unsupported DAM mode".into())),
    }
}

/// Decompresses an RFC 6282 IPHC header from the front of `data`, returning
/// the reconstructed header and the remaining (uncompressed) payload slice.
pub fn decompress<'a>(
    data: &'a [u8],
    src_l2: Option<&L2Addr>,
    dst_l2: Option<&L2Addr>,
) -> Result<(Ipv6Header, &'a [u8]), CodecError> {
    if data.len() < 2 {
        return Err(CodecError::Truncated);
    }
    let byte0 = data[0];
    if byte0 & 0xE0 != 0x60 {
        return Err(CodecError::InvalidHeader(
            "not an IPHC dispatch byte".into(),
        ));
    }
    let tf = (byte0 >> 3) & 0b11;
    let nh = (byte0 >> 2) & 0b1;
    let hlim_mode = byte0 & 0b11;

    let byte1 = data[1];
    if byte1 & 0b1100_0100 != 0 {
        // CID (bit 7), SAC (bit 6), DAC (bit 2) — address-context
        // compression, out of scope per the module doc. Without this
        // check idx=2 would misparse the CID extension byte and/or
        // treat a context-derived address as a link-local one.
        return Err(CodecError::InvalidHeader(
            "address-context compression (CID/SAC/DAC) not supported".into(),
        ));
    }
    let sam = (byte1 >> 4) & 0b11;
    let m = (byte1 >> 3) & 0b1;
    let dam = byte1 & 0b11;

    let mut idx = 2;
    let (traffic_class, flow_label) = parse_traffic_class_flow_label(tf, data, &mut idx)?;
    let hop_limit = parse_hop_limit(hlim_mode, data, &mut idx)?;

    if nh != 0 {
        return Err(CodecError::InvalidHeader(
            "NHC compression not supported".into(),
        ));
    }
    if data.len() < idx + 1 {
        return Err(CodecError::Truncated);
    }
    let next_header = data[idx];
    idx += 1;

    let src = parse_src_addr(sam, data, &mut idx, src_l2)?;
    let dst = parse_dst_addr(m, dam, data, &mut idx, dst_l2)?;
    debug_assert!(
        idx <= data.len(),
        "parsed index must stay within the input slice"
    );

    let header = Ipv6Header {
        traffic_class,
        flow_label,
        next_header,
        hop_limit,
        src,
        dst,
    };
    Ok((header, &data[idx..]))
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
    first.extend_from_slice(&datagram[..first_payload_len]);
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
        frag.extend_from_slice(&datagram[offset..end]);
        frags.push(frag);
        offset = end;
    }
    Ok(frags)
}

struct ReassemblyState {
    buf: Vec<u8>,
    filled: Vec<bool>,
    // Insertion order among currently-pending entries — the newest
    // entry has the highest sequence number. Used to evict the oldest
    // entry when a new datagram arrives at capacity, so a burst of
    // never-completed fragments (crafted or otherwise) can only ever
    // stall the *oldest* in-flight reassemblies, not incoming ones.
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
        if frag.len() < 4 {
            return Err(CodecError::Truncated);
        }
        let disp = frag[0] & 0xF8;
        let size = (((frag[0] & 0x07) as usize) << 8) | frag[1] as usize;
        let tag = u16::from_be_bytes([frag[2], frag[3]]);

        if size == 0 {
            return Err(CodecError::InvalidHeader("zero-size fragment".into()));
        }

        let (offset_bytes, payload): (usize, &[u8]) = if disp == FRAG_FIRST {
            (0, &frag[4..])
        } else if disp == FRAG_SUBSEQUENT {
            if frag.len() < 5 {
                return Err(CodecError::Truncated);
            }
            ((frag[4] as usize) * 8, &frag[5..])
        } else {
            return Err(CodecError::InvalidHeader("not a fragment header".into()));
        };

        let key: ReassemblyKey = (src_l2.copied(), dst_l2.copied(), tag);

        if !self.pending.contains_key(&key) && self.pending.len() >= MAX_PENDING_REASSEMBLIES {
            let oldest = self
                .pending
                .iter()
                .min_by_key(|(_, state)| state.sequence)
                .map(|(&key, _)| key);
            if let Some(oldest) = oldest {
                self.pending.remove(&oldest);
            }
        }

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
        let end = offset_bytes + payload.len();
        if end > state.buf.len() {
            return Err(CodecError::InvalidHeader(
                "fragment exceeds datagram size".into(),
            ));
        }
        if state.filled[offset_bytes..end].iter().any(|f| *f) {
            return Err(CodecError::InvalidHeader("overlapping fragment".into()));
        }
        state.buf[offset_bytes..end].copy_from_slice(payload);
        for f in &mut state.filled[offset_bytes..end] {
            *f = true;
        }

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
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_header(traffic_class: u8, flow_label: u32, hop_limit: u8) -> Ipv6Header {
        Ipv6Header {
            traffic_class,
            flow_label,
            next_header: 17, // UDP
            hop_limit,
            src: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            dst: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
        }
    }

    #[test]
    fn round_trips_fully_inline_header() {
        let header = sample_header(0x20, 0x12345, 42);
        let payload = b"hello 6lowpan";
        let compressed = compress(&header, payload, None, None);
        let (decoded, rest) = decompress(&compressed, None, None).unwrap();
        assert_eq!(decoded, header);
        assert_eq!(rest, payload);
    }

    #[test]
    fn round_trips_fully_elided_fields() {
        let header = sample_header(0, 0, 64);
        let payload = b"x";
        let compressed = compress(&header, payload, None, None);
        // TF elided (0 bytes) + HLIM elided (0 bytes) should beat the fully-inline case.
        let inline = compress(&sample_header(1, 1, 1), payload, None, None);
        assert!(compressed.len() < inline.len());
        let (decoded, rest) = decompress(&compressed, None, None).unwrap();
        assert_eq!(decoded, header);
        assert_eq!(rest, payload);
    }

    #[test]
    fn elides_link_local_addresses_derived_from_l2() {
        let src_l2 = L2Addr::Extended([0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]);
        let dst_l2 = L2Addr::Short([0xbe, 0xef]);
        let header = Ipv6Header {
            traffic_class: 0,
            flow_label: 0,
            next_header: 17,
            hop_limit: 64,
            src: link_local_from_l2(&src_l2),
            dst: link_local_from_l2(&dst_l2),
        };
        let payload = b"link-local";
        let compressed = compress(&header, payload, Some(&src_l2), Some(&dst_l2));
        // 2-byte IPHC base only — both addresses and TF/HLIM all elided.
        assert_eq!(compressed.len(), 2 + 1 + payload.len());
        let (decoded, rest) = decompress(&compressed, Some(&src_l2), Some(&dst_l2)).unwrap();
        assert_eq!(decoded, header);
        assert_eq!(rest, payload);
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
        let compressed = compress(&header, b"", Some(&src_l2), None);
        assert!(matches!(
            decompress(&compressed, None, None),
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
        let compressed = compress(&header, b"m", None, None);
        let (decoded, _) = decompress(&compressed, None, None).unwrap();
        assert_eq!(decoded.dst, header.dst);
        assert!(decoded.dst.is_multicast());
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
        reasm.feed(&frags[0], None, None).unwrap();
        assert!(matches!(
            reasm.feed(&frags[0], None, None),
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
            reasm.feed(&frag[0], None, None).unwrap();
        }
        assert_eq!(reasm.pending.len(), MAX_PENDING_REASSEMBLIES);

        // At capacity, a new tag evicts the oldest pending entry (tag 0)
        // rather than being rejected outright.
        let overflow_frag = fragment(&[0u8; 100], 20, MAX_PENDING_REASSEMBLIES as u16).unwrap();
        reasm.feed(&overflow_frag[0], None, None).unwrap();
        assert_eq!(reasm.pending.len(), MAX_PENDING_REASSEMBLIES);
        assert!(!reasm.pending.contains_key(&(None, None, 0)));
    }
}
