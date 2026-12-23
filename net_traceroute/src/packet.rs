//! Wire-format probe builders and reply parsers for IPv4/IPv6 ICMP Echo,
//! Paris UDP, and Paris TCP SYN traceroute probes.
//!
//! All packet headers and checksums use `etherparse` where supported and
//! small, strictly bounded pure functions for Paris compensating words.

use etherparse::icmpv4::{DestUnreachableHeader, TimeExceededCode as V4TimeExceededCode};
use etherparse::icmpv6::{
    DestUnreachableCode as V6DestUnreachableCode, TimeExceededCode as V6TimeExceededCode,
};
use etherparse::{
    IcmpEchoHeader, Icmpv4Header, Icmpv4Type, Icmpv6Header, Icmpv6Type, IpNumber, Ipv4HeaderSlice,
    Ipv6ExtensionsSlice, Ipv6HeaderSlice, UdpHeader,
};
#[cfg(any(unix, test, fuzzing))]
use etherparse::{Ipv4Header, TcpHeader, TcpHeaderSlice};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Fixed 2-byte marker placed ahead of the Paris UDP compensating word.
const PARIS_UDP_MARKER: [u8; 2] = [0x4E, 0x54]; // "NT"

/// UDP probe payload length.
pub const UDP_PAYLOAD_LEN: usize = 4;

/// Minimum transport bytes quoted inside ICMP Time Exceeded / Destination
/// Unreachable messages (RFC 792 / RFC 4443).
const MIN_EMBEDDED_TRANSPORT_LEN: usize = 8;

/// Identifying fields for an in-flight probe, used to correlate ICMP/ICMPv6
/// error messages and direct replies back to the probe that triggered them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeKey {
    /// ICMPv4 / ICMPv6 Echo Request identifier and sequence number.
    Icmp {
        /// Echo identifier.
        id: u16,
        /// Echo sequence number.
        seq: u16,
    },
    /// UDP probe tuple plus the two values that differ on every probe. A
    /// quoted datagram matches on either one: routers that quote only 8
    /// transport bytes give just the checksum, while a kernel quoting a
    /// packet whose checksum was left to the network card gives a
    /// meaningless checksum but the whole payload.
    Udp {
        /// Source port.
        src_port: u16,
        /// Destination port.
        dst_port: u16,
        /// Expected RFC 768 / RFC 2460 UDP checksum.
        checksum: u16,
        /// The probe's payload.
        payload: [u8; UDP_PAYLOAD_LEN],
    },
    /// TCP probe tuple and expected sequence number.
    Tcp {
        /// Source port.
        src_port: u16,
        /// Destination port.
        dst_port: u16,
        /// Expected initial TCP sequence number, or `None` when the OS chose
        /// it (`connect()` probes) and any value has to match.
        seq: Option<u32>,
    },
}

/// What a socket read turned out to be once matched against a [`ProbeKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    /// A router along the path replied with Time Exceeded: the probe's
    /// TTL/hop limit expired at `from`.
    HopExpired {
        /// Address of the intermediate router.
        from: IpAddr,
    },
    /// The target replied directly (Echo Reply, UDP Port Unreachable from
    /// target, or TCP SYN-ACK/RST from target).
    DestinationReached {
        /// Address of the destination.
        from: IpAddr,
    },
    /// The target or an intermediate router returned Destination
    /// Unreachable (other than UDP Port Unreachable from the target).
    DestinationUnreachable {
        /// Address that sent the unreachable message.
        from: IpAddr,
    },
}

/// Ones'-complement 16-bit addition with end-around carry.
#[inline]
fn ones_complement_add(a: u16, b: u16) -> u16 {
    let sum = u32::from(a) + u32::from(b);
    let folded = (sum & 0xFFFF) + (sum >> 16);
    ((folded & 0xFFFF) + (folded >> 16)) as u16
}

fn sum_u16_words(bytes: &[u8]) -> u16 {
    let mut sum = 0u16;
    let (chunks, remainder) = bytes.as_chunks::<2>();
    for pair in chunks {
        sum = ones_complement_add(sum, u16::from_be_bytes(*pair));
    }
    if let Some(&last) = remainder.first() {
        sum = ones_complement_add(sum, u16::from_be_bytes([last, 0]));
    }
    sum
}

/// Builds an ICMPv4 Echo Request (RFC 792).
///
/// When `paris` is `true`, appends a 2-byte compensating payload `(!seq)` so
/// that `seq + payload_word == 0xFFFF` in ones'-complement arithmetic, keeping
/// the ICMPv4 checksum constant across every TTL and probe index for a given
/// `id`.
#[must_use]
pub fn build_icmpv4_echo(id: u16, seq: u16, paris: bool) -> Vec<u8> {
    let comp = (!seq).to_be_bytes();
    let payload: &[u8] = if paris { &comp } else { &[] };
    let header =
        Icmpv4Header::with_checksum(Icmpv4Type::EchoRequest(IcmpEchoHeader { id, seq }), payload);
    let mut out = Vec::with_capacity(header.header_len() + payload.len());
    out.extend_from_slice(&header.to_bytes());
    out.extend_from_slice(payload);
    out
}

/// Builds an ICMPv6 Echo Request (RFC 4443).
///
/// The OS kernel computes and overwrites the ICMPv6 checksum on send for raw
/// `IPPROTO_ICMPV6` sockets (RFC 3542 Section 3.1). When `paris` is `true`,
/// appending `(!seq)` ensures the kernel-computed checksum stays constant
/// across every TTL and probe index for a given `(src_ip, dst_ip, id)`.
#[must_use]
pub fn build_icmpv6_echo(id: u16, seq: u16, paris: bool) -> Vec<u8> {
    let comp = (!seq).to_be_bytes();
    let payload: &[u8] = if paris { &comp } else { &[] };
    let header = Icmpv6Header::new(Icmpv6Type::EchoRequest(IcmpEchoHeader { id, seq }));
    let mut out = Vec::with_capacity(header.header_len() + payload.len());
    out.extend_from_slice(&header.to_bytes());
    out.extend_from_slice(payload);
    out
}

/// Computes a 4-byte UDP payload `[marker0, marker1, comp0, comp1]` whose
/// resulting RFC 768 / RFC 2460 UDP checksum equals `target_checksum` (mapping
/// `0x0000` to `0xFFFF`).
///
/// If `src_ip` and `dst_ip` have mismatched IP address families, returns
/// `[marker0, marker1, 0, 0]`.
#[must_use]
pub fn udp_paris_payload(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    target_checksum: u16,
) -> [u8; 4] {
    let udp_len: u16 = 8 + 4;
    let pseudo_sum = match (src_ip, dst_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let mut acc = sum_u16_words(&s.octets());
            acc = ones_complement_add(acc, sum_u16_words(&d.octets()));
            acc = ones_complement_add(acc, u16::from(IpNumber::UDP.0));
            ones_complement_add(acc, udp_len)
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let mut acc = sum_u16_words(&s.octets());
            acc = ones_complement_add(acc, sum_u16_words(&d.octets()));
            acc = ones_complement_add(acc, udp_len);
            ones_complement_add(acc, u16::from(IpNumber::UDP.0))
        }
        _ => return [PARIS_UDP_MARKER[0], PARIS_UDP_MARKER[1], 0, 0],
    };

    let marker_word = u16::from_be_bytes(PARIS_UDP_MARKER);
    let mut base = ones_complement_add(pseudo_sum, src_port);
    base = ones_complement_add(base, dst_port);
    base = ones_complement_add(base, udp_len);
    base = ones_complement_add(base, marker_word);

    let desired = if target_checksum == 0 {
        0xFFFF
    } else {
        target_checksum
    };
    let comp = !ones_complement_add(base, desired);
    let comp_bytes = comp.to_be_bytes();
    [
        PARIS_UDP_MARKER[0],
        PARIS_UDP_MARKER[1],
        comp_bytes[0],
        comp_bytes[1],
    ]
}

/// The UDP checksum a Paris probe is steered to: never zero, and different
/// for every `seq` with a non-zero high byte (the TTL) within one trace.
#[must_use]
pub fn udp_probe_checksum(id: u16, seq: u16) -> u16 {
    let value = (u32::from(id) + u32::from(seq)) % 0xFFFF + 1;
    value as u16
}

/// Builds the payload that identifies UDP probe `seq` and returns it with
/// the checksum the datagram will carry on the wire.
///
/// With `paris`, the payload steers the checksum to [`udp_probe_checksum`];
/// without it, the payload simply carries `seq`.
#[must_use]
pub fn udp_probe(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    id: u16,
    seq: u16,
    paris: bool,
) -> ([u8; UDP_PAYLOAD_LEN], u16) {
    if paris {
        let checksum = udp_probe_checksum(id, seq);
        let payload = udp_paris_payload(src_ip, dst_ip, src_port, dst_port, checksum);
        return (payload, checksum);
    }
    let [hi, lo] = seq.to_be_bytes();
    let payload = [PARIS_UDP_MARKER[0], PARIS_UDP_MARKER[1], hi, lo];
    let checksum = compute_udp_checksum(src_ip, dst_ip, src_port, dst_port, &payload);
    (payload, checksum)
}

/// Computes the exact RFC 768 / RFC 2460 UDP checksum for a packet with the
/// given addresses, ports, and payload (mapping `0x0000` to `0xFFFF`).
#[must_use]
pub fn compute_udp_checksum(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> u16 {
    let Ok(udp) = UdpHeader::without_ipv4_checksum(src_port, dst_port, payload.len()) else {
        return 0;
    };
    let raw = match (src_ip, dst_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            udp.calc_checksum_ipv4_raw(s.octets(), d.octets(), payload)
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            udp.calc_checksum_ipv6_raw(s.octets(), d.octets(), payload)
        }
        _ => Ok(0),
    };
    let csum = raw.unwrap_or(0);
    if csum == 0 { 0xFFFF } else { csum }
}

/// Builds a complete IPv4 + TCP SYN packet with valid IPv4 header and TCP
/// checksums, ready for raw injection with `IP_HDRINCL`.
#[cfg(any(unix, test, fuzzing))]
#[must_use]
pub fn build_tcp_syn_v4(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ttl: u8,
) -> Vec<u8> {
    let mut tcp = TcpHeader::new(src_port, dst_port, seq, 65535);
    tcp.syn = true;
    tcp.checksum = tcp
        .calc_checksum_ipv4_raw(src_ip.octets(), dst_ip.octets(), &[])
        .unwrap_or(0);
    let tcp_bytes = tcp.to_bytes();

    let mut ip = Ipv4Header::new(
        tcp_bytes.len() as u16,
        ttl,
        IpNumber::TCP,
        src_ip.octets(),
        dst_ip.octets(),
    )
    .unwrap_or_default();
    ip.dont_fragment = true;
    ip.header_checksum = ip.calc_header_checksum();
    let ip_bytes = ip.to_bytes();

    let mut out = Vec::with_capacity(ip_bytes.len() + tcp_bytes.len());
    out.extend_from_slice(&ip_bytes);
    out.extend_from_slice(&tcp_bytes);
    out
}

/// Builds a TCP SYN segment with a valid IPv6 pseudo-header checksum, ready
/// to be sent on a raw `IPPROTO_TCP` IPv6 socket.
#[cfg(any(unix, test, fuzzing))]
#[must_use]
pub fn build_tcp_syn_segment_v6(
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
) -> Vec<u8> {
    let mut tcp = TcpHeader::new(src_port, dst_port, seq, 65535);
    tcp.syn = true;
    tcp.checksum = tcp
        .calc_checksum_ipv6_raw(src_ip.octets(), dst_ip.octets(), &[])
        .unwrap_or(0);
    tcp.to_bytes().to_vec()
}

#[cfg(any(unix, test, fuzzing))]
fn tcp_syn_reply_matches(
    tcp: &TcpHeaderSlice<'_>,
    src_port: u16,
    dst_port: u16,
    expected_seq: u32,
) -> bool {
    if tcp.source_port() != dst_port || tcp.destination_port() != src_port {
        return false;
    }
    let expected_ack = expected_seq.wrapping_add(1);
    if tcp.syn() && tcp.ack() {
        return tcp.acknowledgment_number() == expected_ack;
    }
    if tcp.rst() {
        return !tcp.ack() || tcp.acknowledgment_number() == expected_ack;
    }
    false
}

/// Parses a raw IPv4 TCP packet looking for a `SYN+ACK` or `RST` reply to
/// our probe tuple and initial sequence number.
#[cfg(any(unix, test, fuzzing))]
#[must_use]
pub fn parse_tcp_reply_v4(
    raw: &[u8],
    expected_target: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    expected_seq: u32,
) -> Option<Reply> {
    let ip = Ipv4HeaderSlice::from_slice(raw).ok()?;
    if ip.protocol() != IpNumber::TCP || is_fragmented(raw, &ip) {
        return None;
    }
    let from = ip.source_addr();
    if from != expected_target {
        return None;
    }
    let tcp_bytes = slice_ip_payload(raw, ip.slice().len(), &ip)?;
    let tcp = TcpHeaderSlice::from_slice(tcp_bytes).ok()?;
    if !tcp_syn_reply_matches(&tcp, src_port, dst_port, expected_seq) {
        return None;
    }
    Some(Reply::DestinationReached {
        from: IpAddr::V4(from),
    })
}

/// Parses a raw TCP segment (without IPv6 header, as delivered on Unix raw
/// `IPPROTO_TCP` IPv6 sockets) looking for a `SYN+ACK` or `RST` reply.
#[cfg(any(unix, test, fuzzing))]
#[must_use]
pub fn parse_tcp_reply_v6(
    tcp_bytes: &[u8],
    from: Ipv6Addr,
    expected_target: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    expected_seq: u32,
) -> Option<Reply> {
    if from != expected_target {
        return None;
    }
    let tcp = TcpHeaderSlice::from_slice(tcp_bytes).ok()?;
    if !tcp_syn_reply_matches(&tcp, src_port, dst_port, expected_seq) {
        return None;
    }
    Some(Reply::DestinationReached {
        from: IpAddr::V6(from),
    })
}

fn read_be_u16(slice: &[u8], offset: usize) -> Option<u16> {
    let b0 = *slice.get(offset)?;
    let b1 = *slice.get(offset.checked_add(1)?)?;
    Some(u16::from_be_bytes([b0, b1]))
}

fn read_be_u32(slice: &[u8], offset: usize) -> Option<u32> {
    let b0 = *slice.get(offset)?;
    let b1 = *slice.get(offset.checked_add(1)?)?;
    let b2 = *slice.get(offset.checked_add(2)?)?;
    let b3 = *slice.get(offset.checked_add(3)?)?;
    Some(u32::from_be_bytes([b0, b1, b2, b3]))
}

fn embedded_udp_matches(
    transport: &[u8],
    src_port: u16,
    dst_port: u16,
    checksum: u16,
    payload: [u8; UDP_PAYLOAD_LEN],
) -> bool {
    if transport.len() < MIN_EMBEDDED_TRANSPORT_LEN {
        return false;
    }
    let (Some(sp), Some(dp), Some(csum)) = (
        read_be_u16(transport, 0),
        read_be_u16(transport, 2),
        read_be_u16(transport, 6),
    ) else {
        return false;
    };
    let quoted_payload = transport
        .get(MIN_EMBEDDED_TRANSPORT_LEN..)
        .and_then(|rest| rest.get(..UDP_PAYLOAD_LEN));
    sp == src_port && dp == dst_port && (csum == checksum || quoted_payload == Some(&payload[..]))
}

fn embedded_tcp_matches(transport: &[u8], src_port: u16, dst_port: u16, seq: Option<u32>) -> bool {
    if transport.len() < MIN_EMBEDDED_TRANSPORT_LEN {
        return false;
    }
    let (Some(sp), Some(dp), Some(tcp_seq)) = (
        read_be_u16(transport, 0),
        read_be_u16(transport, 2),
        read_be_u32(transport, 4),
    ) else {
        return false;
    };
    sp == src_port && dp == dst_port && seq.is_none_or(|seq| tcp_seq == seq)
}

fn embedded_v4_matches(
    icmp_body: &[u8],
    expected_target: Ipv4Addr,
    probe: &ProbeKey,
) -> Option<()> {
    let embedded = icmp_body.get(Icmpv4Header::MIN_LEN..)?;
    let embedded_ip = Ipv4HeaderSlice::from_slice(embedded).ok()?;
    if embedded_ip.is_fragmenting_payload() || embedded_ip.destination_addr() != expected_target {
        return None;
    }
    let transport = embedded.get(embedded_ip.slice().len()..)?;
    match (embedded_ip.protocol(), *probe) {
        (IpNumber::ICMP, ProbeKey::Icmp { id, seq }) => {
            let (hdr, _) = Icmpv4Header::from_slice(transport).ok()?;
            match hdr.icmp_type {
                Icmpv4Type::EchoRequest(echo) if echo.id == id && echo.seq == seq => Some(()),
                _ => None,
            }
        }
        (
            IpNumber::UDP,
            ProbeKey::Udp {
                src_port,
                dst_port,
                checksum,
                payload,
            },
        ) if embedded_udp_matches(transport, src_port, dst_port, checksum, payload) => Some(()),
        (
            IpNumber::TCP,
            ProbeKey::Tcp {
                src_port,
                dst_port,
                seq,
            },
        ) if embedded_tcp_matches(transport, src_port, dst_port, seq) => Some(()),
        _ => None,
    }
}

fn embedded_v6_matches(
    icmp_body: &[u8],
    expected_target: Ipv6Addr,
    probe: &ProbeKey,
) -> Option<()> {
    let embedded = icmp_body.get(Icmpv6Header::MIN_LEN..)?;
    let embedded_ip = Ipv6HeaderSlice::from_slice(embedded).ok()?;
    if embedded_ip.destination_addr() != expected_target {
        return None;
    }
    let after_ip = embedded.get(embedded_ip.slice().len()..)?;
    let (exts, next_header, transport) =
        Ipv6ExtensionsSlice::from_slice(embedded_ip.next_header(), after_ip).ok()?;
    if exts.is_fragmenting_payload() {
        return None;
    }
    match (next_header, *probe) {
        (IpNumber::IPV6_ICMP, ProbeKey::Icmp { id, seq }) => {
            let (hdr, _) = Icmpv6Header::from_slice(transport).ok()?;
            match hdr.icmp_type {
                Icmpv6Type::EchoRequest(echo) if echo.id == id && echo.seq == seq => Some(()),
                _ => None,
            }
        }
        (
            IpNumber::UDP,
            ProbeKey::Udp {
                src_port,
                dst_port,
                checksum,
                payload,
            },
        ) if embedded_udp_matches(transport, src_port, dst_port, checksum, payload) => Some(()),
        (
            IpNumber::TCP,
            ProbeKey::Tcp {
                src_port,
                dst_port,
                seq,
            },
        ) if embedded_tcp_matches(transport, src_port, dst_port, seq) => Some(()),
        _ => None,
    }
}

/// Parses one raw IPv4 ICMP socket read (IPv4 header + ICMPv4 message) and
/// matches it against `expected_target` and `probe`.
#[must_use]
pub fn parse_reply_v4(raw: &[u8], expected_target: Ipv4Addr, probe: &ProbeKey) -> Option<Reply> {
    let ip = Ipv4HeaderSlice::from_slice(raw).ok()?;
    if ip.protocol() != IpNumber::ICMP || is_fragmented(raw, &ip) {
        return None;
    }
    let from = ip.source_addr();
    let icmp = slice_ip_payload(raw, ip.slice().len(), &ip)?;
    let (header, payload) = Icmpv4Header::from_slice(icmp).ok()?;
    let expected = Icmpv4Header::with_checksum(header.icmp_type.clone(), payload);
    if header.checksum != expected.checksum {
        return None;
    }

    let from_ip = IpAddr::V4(from);
    match header.icmp_type {
        Icmpv4Type::EchoReply(echo) => match *probe {
            ProbeKey::Icmp { id, seq }
                if from == expected_target && echo.id == id && echo.seq == seq =>
            {
                Some(Reply::DestinationReached { from: from_ip })
            }
            _ => None,
        },
        Icmpv4Type::TimeExceeded(V4TimeExceededCode::TtlExceededInTransit) => {
            embedded_v4_matches(icmp, expected_target, probe)
                .map(|()| Reply::HopExpired { from: from_ip })
        }
        Icmpv4Type::DestinationUnreachable(code) => {
            embedded_v4_matches(icmp, expected_target, probe).map(|()| {
                if matches!(probe, ProbeKey::Udp { .. })
                    && code == DestUnreachableHeader::Port
                    && from == expected_target
                {
                    Reply::DestinationReached { from: from_ip }
                } else {
                    Reply::DestinationUnreachable { from: from_ip }
                }
            })
        }
        _ => None,
    }
}

/// Parses one raw ICMPv6 message (without IPv6 header, as delivered on raw
/// `IPPROTO_ICMPV6` sockets) and matches it against `expected_target` and
/// `probe`.
#[must_use]
pub fn parse_reply_v6(
    icmp_bytes: &[u8],
    from: Ipv6Addr,
    expected_target: Ipv6Addr,
    probe: &ProbeKey,
) -> Option<Reply> {
    let (header, _) = Icmpv6Header::from_slice(icmp_bytes).ok()?;
    let from_ip = IpAddr::V6(from);

    match header.icmp_type {
        Icmpv6Type::EchoReply(echo) => match *probe {
            ProbeKey::Icmp { id, seq }
                if from == expected_target && echo.id == id && echo.seq == seq =>
            {
                Some(Reply::DestinationReached { from: from_ip })
            }
            _ => None,
        },
        Icmpv6Type::TimeExceeded(V6TimeExceededCode::HopLimitExceeded) => {
            embedded_v6_matches(icmp_bytes, expected_target, probe)
                .map(|()| Reply::HopExpired { from: from_ip })
        }
        Icmpv6Type::DestinationUnreachable(code) => {
            embedded_v6_matches(icmp_bytes, expected_target, probe).map(|()| {
                if matches!(probe, ProbeKey::Udp { .. })
                    && code == V6DestUnreachableCode::Port
                    && from == expected_target
                {
                    Reply::DestinationReached { from: from_ip }
                } else {
                    Reply::DestinationUnreachable { from: from_ip }
                }
            })
        }
        _ => None,
    }
}

/// Backward-compatible wrapper around [`parse_reply_v4`] for IPv4 ICMP Echo
/// probes (used by existing fuzz harnesses).
#[cfg(any(test, fuzzing))]
#[must_use]
pub fn parse_reply(
    raw: &[u8],
    expected_target: Ipv4Addr,
    expected_id: u16,
    expected_seq: u16,
) -> Option<Reply> {
    parse_reply_v4(
        raw,
        expected_target,
        &ProbeKey::Icmp {
            id: expected_id,
            seq: expected_seq,
        },
    )
}

fn is_fragmented(raw: &[u8], ip: &Ipv4HeaderSlice<'_>) -> bool {
    #[cfg(target_os = "macos")]
    {
        let _ = ip;
        let Ok(off_bytes) = raw.get(6..8).ok_or(()).and_then(<[u8; 2]>::try_from) else {
            return true;
        };
        let ip_off = u16::from_ne_bytes(off_bytes);
        (ip_off & 0x3FFF) != 0
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = raw;
        ip.is_fragmenting_payload()
    }
}

fn slice_ip_payload<'a>(raw: &'a [u8], ihl: usize, ip: &Ipv4HeaderSlice<'_>) -> Option<&'a [u8]> {
    #[cfg(target_os = "macos")]
    {
        let _ = ip;
        raw.get(ihl..)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let payload_len = usize::from(ip.payload_len().ok()?);
        raw.get(ihl..ihl.checked_add(payload_len)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::Ipv6Header;

    fn wrap_in_ipv4(src: Ipv4Addr, dst: Ipv4Addr, proto: IpNumber, payload: &[u8]) -> Vec<u8> {
        let mut ip =
            Ipv4Header::new(payload.len() as u16, 64, proto, src.octets(), dst.octets()).unwrap();
        ip.header_checksum = ip.calc_header_checksum();
        let mut out = ip.to_bytes().to_vec();
        out.extend_from_slice(payload);
        out
    }

    fn wrap_in_ipv6(src: Ipv6Addr, dst: Ipv6Addr, next: IpNumber, payload: &[u8]) -> Vec<u8> {
        let ip = Ipv6Header {
            traffic_class: 0,
            flow_label: 0.try_into().unwrap(),
            payload_length: payload.len() as u16,
            next_header: next,
            hop_limit: 64,
            source: src.octets(),
            destination: dst.octets(),
        };
        let mut out = ip.to_bytes().to_vec();
        out.extend_from_slice(payload);
        out
    }

    fn make_icmpv4_error(src: Ipv4Addr, icmp_type: Icmpv4Type, embedded_ip: &[u8]) -> Vec<u8> {
        let hdr = Icmpv4Header::with_checksum(icmp_type, embedded_ip);
        let mut msg = hdr.to_bytes().to_vec();
        msg.extend_from_slice(embedded_ip);
        wrap_in_ipv4(src, Ipv4Addr::new(10, 0, 0, 1), IpNumber::ICMP, &msg)
    }

    fn make_icmpv6_error(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        icmp_type: Icmpv6Type,
        embedded_ip: &[u8],
    ) -> Vec<u8> {
        let hdr = Icmpv6Header::with_checksum(icmp_type, src.octets(), dst.octets(), embedded_ip)
            .unwrap();
        let mut msg = hdr.to_bytes().to_vec();
        msg.extend_from_slice(embedded_ip);
        msg
    }

    #[test]
    fn paris_icmpv4_and_icmpv6_have_constant_checksums() {
        let id = 0x4242;
        let v4_ref = {
            let b = build_icmpv4_echo(id, 0x0100, true);
            Icmpv4Header::from_slice(&b).unwrap().0.checksum
        };
        for ttl in 1..=8u16 {
            for idx in 0..3u16 {
                let seq = (ttl << 8) | idx;
                let b = build_icmpv4_echo(id, seq, true);
                let (hdr, rest) = Icmpv4Header::from_slice(&b).unwrap();
                assert_eq!(rest.len(), 2);
                assert_eq!(hdr.checksum, v4_ref);
            }
        }

        let src6 = Ipv6Addr::LOCALHOST;
        let dst6 = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
        let v6_ref = {
            let b = build_icmpv6_echo(id, 0x0100, true);
            let (hdr, rest) = Icmpv6Header::from_slice(&b).unwrap();
            hdr.icmp_type
                .calc_checksum(src6.octets(), dst6.octets(), rest)
                .unwrap()
        };
        for ttl in 1..=8u16 {
            for idx in 0..3u16 {
                let seq = (ttl << 8) | idx;
                let b = build_icmpv6_echo(id, seq, true);
                let (hdr, rest) = Icmpv6Header::from_slice(&b).unwrap();
                let csum = hdr
                    .icmp_type
                    .calc_checksum(src6.octets(), dst6.octets(), rest)
                    .unwrap();
                assert_eq!(csum, v6_ref);
            }
        }
    }

    #[test]
    fn paris_udp_payload_hits_exact_target_checksum_v4_and_v6() {
        let targets = [0x0000u16, 0x0001, 0x1234, 0xABCD, 0xFFFF];
        let s4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let d4 = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        for t in targets {
            let payload = udp_paris_payload(s4, d4, 40000, 33434, t);
            let actual = compute_udp_checksum(s4, d4, 40000, 33434, &payload);
            let expected = if t == 0 { 0xFFFF } else { t };
            assert_eq!(actual, expected, "v4 target={t:#x}");
        }

        let s6 = IpAddr::V6("2001:db8::2".parse().unwrap());
        let d6 = IpAddr::V6("2001:db8::8".parse().unwrap());
        for t in targets {
            let payload = udp_paris_payload(s6, d6, 40000, 33434, t);
            let actual = compute_udp_checksum(s6, d6, 40000, 33434, &payload);
            let expected = if t == 0 { 0xFFFF } else { t };
            assert_eq!(actual, expected, "v6 target={t:#x}");
        }
    }

    #[test]
    fn every_udp_probe_has_its_own_checksum_and_payload() {
        use std::collections::HashSet;
        let s4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let d4 = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        for id in [0u16, 0x7FFF, 0xFFFE, 0xFFFF] {
            let mut checksums = HashSet::new();
            let mut payloads = HashSet::new();
            // Every (ttl, probe) pair a trace can use.
            for seq in 0x0100..=u16::MAX {
                let (payload, checksum) = udp_probe(s4, d4, 40000, 33434, id, seq, true);
                assert_ne!(checksum, 0);
                assert!(checksums.insert(checksum), "id={id:#x} seq={seq:#x}");
                assert!(payloads.insert(payload), "id={id:#x} seq={seq:#x}");
            }
            for seq in [0x0100, 0x0101, 0xFFFF] {
                for paris in [true, false] {
                    let (payload, checksum) = udp_probe(s4, d4, 40000, 33434, id, seq, paris);
                    assert_eq!(
                        compute_udp_checksum(s4, d4, 40000, 33434, &payload),
                        checksum
                    );
                }
            }
        }
    }

    #[test]
    fn a_quoted_udp_probe_matches_by_checksum_or_payload_and_never_another_probe() {
        let src = Ipv4Addr::new(10, 0, 0, 2);
        let target = Ipv4Addr::new(8, 8, 8, 8);
        let probe = |seq| udp_probe(src.into(), target.into(), 41000, 33434, 7, seq, true);
        let quote = |checksum: u16, payload: &[u8]| {
            let mut dgram = UdpHeader {
                source_port: 41000,
                destination_port: 33434,
                length: 12,
                checksum,
            }
            .to_bytes()
            .to_vec();
            dgram.extend_from_slice(payload);
            make_icmpv4_error(
                Ipv4Addr::new(192, 0, 2, 1),
                Icmpv4Type::TimeExceeded(V4TimeExceededCode::TtlExceededInTransit),
                &wrap_in_ipv4(src, target, IpNumber::UDP, &dgram),
            )
        };
        let (payload, checksum) = probe(0x0200);
        let key = ProbeKey::Udp {
            src_port: 41000,
            dst_port: 33434,
            checksum,
            payload,
        };
        // Only the pseudo-header sum, as left for the network card.
        let partial = 0xFE1F;
        assert!(parse_reply_v4(&quote(checksum, &[]), target, &key).is_some());
        assert!(parse_reply_v4(&quote(partial, &payload), target, &key).is_some());

        let (late_payload, late_checksum) = probe(0x0100);
        assert_eq!(
            parse_reply_v4(&quote(late_checksum, &[]), target, &key),
            None
        );
        assert_eq!(
            parse_reply_v4(&quote(partial, &late_payload), target, &key),
            None
        );
        assert_eq!(parse_reply_v4(&quote(partial, &[]), target, &key), None);
    }

    #[test]
    fn udp_v4_port_unreachable_from_target_is_destination_reached() {
        let src = Ipv4Addr::new(10, 0, 0, 2);
        let target = Ipv4Addr::new(8, 8, 8, 8);
        let payload = udp_paris_payload(IpAddr::V4(src), IpAddr::V4(target), 41000, 33434, 0xBEEF);
        let udp = UdpHeader {
            source_port: 41000,
            destination_port: 33434,
            length: 12,
            checksum: 0xBEEF,
        };
        let mut dgram = udp.to_bytes().to_vec();
        dgram.extend_from_slice(&payload);
        // Routers commonly quote only IP header + first 8 bytes.
        let embedded = wrap_in_ipv4(src, target, IpNumber::UDP, dgram.get(..8).unwrap());
        let probe = ProbeKey::Udp {
            src_port: 41000,
            dst_port: 33434,
            checksum: 0xBEEF,
            payload,
        };

        let raw = make_icmpv4_error(
            target,
            Icmpv4Type::DestinationUnreachable(DestUnreachableHeader::Port),
            &embedded,
        );
        assert_eq!(
            parse_reply_v4(&raw, target, &probe),
            Some(Reply::DestinationReached {
                from: IpAddr::V4(target)
            })
        );

        let router = Ipv4Addr::new(192, 0, 2, 1);
        let te = make_icmpv4_error(
            router,
            Icmpv4Type::TimeExceeded(V4TimeExceededCode::TtlExceededInTransit),
            &embedded,
        );
        assert_eq!(
            parse_reply_v4(&te, target, &probe),
            Some(Reply::HopExpired {
                from: IpAddr::V4(router)
            })
        );
    }

    #[test]
    fn tcp_v4_syn_ack_rst_and_icmp_embedded_parsing() {
        let src = Ipv4Addr::new(10, 0, 0, 2);
        let target = Ipv4Addr::new(93, 184, 216, 34);
        let syn = build_tcp_syn_v4(src, target, 45000, 443, 0x1122_3344, 5);
        assert!(Ipv4HeaderSlice::from_slice(&syn).is_ok());

        let mut syn_ack = TcpHeader::new(443, 45000, 0xAABB_CCDD, 65535);
        syn_ack.syn = true;
        syn_ack.ack = true;
        syn_ack.acknowledgment_number = 0x1122_3345;
        let raw_sa = wrap_in_ipv4(target, src, IpNumber::TCP, &syn_ack.to_bytes());
        assert_eq!(
            parse_tcp_reply_v4(&raw_sa, target, 45000, 443, 0x1122_3344),
            Some(Reply::DestinationReached {
                from: IpAddr::V4(target)
            })
        );
        assert_eq!(
            parse_tcp_reply_v4(&raw_sa, target, 45000, 443, 0x9999_9999),
            None
        );

        let mut rst = TcpHeader::new(443, 45000, 0, 0);
        rst.rst = true;
        let raw_rst = wrap_in_ipv4(target, src, IpNumber::TCP, &rst.to_bytes());
        assert_eq!(
            parse_tcp_reply_v4(&raw_rst, target, 45000, 443, 0x1122_3344),
            Some(Reply::DestinationReached {
                from: IpAddr::V4(target)
            })
        );

        let embedded_8 = wrap_in_ipv4(src, target, IpNumber::TCP, syn.get(20..28).unwrap());
        let router = Ipv4Addr::new(198, 51, 100, 1);
        let te = make_icmpv4_error(
            router,
            Icmpv4Type::TimeExceeded(V4TimeExceededCode::TtlExceededInTransit),
            &embedded_8,
        );
        let probe = ProbeKey::Tcp {
            src_port: 45000,
            dst_port: 443,
            seq: Some(0x1122_3344),
        };
        assert_eq!(
            parse_reply_v4(&te, target, &probe),
            Some(Reply::HopExpired {
                from: IpAddr::V4(router)
            })
        );
    }

    #[test]
    fn ipv6_extension_headers_and_icmpv6_udp_tcp_replies() {
        let src = "2001:db8::2".parse::<Ipv6Addr>().unwrap();
        let router = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
        let target = "2001:db8::8".parse::<Ipv6Addr>().unwrap();

        // Destination Options header (8 bytes) before UDP header.
        let mut ext_and_udp = vec![IpNumber::UDP.0, 0, 0, 0, 0, 0, 0, 0];
        let udp = UdpHeader {
            source_port: 42000,
            destination_port: 33434,
            length: 12,
            checksum: 0xCAFE,
        };
        ext_and_udp.extend_from_slice(&udp.to_bytes());
        let embedded = wrap_in_ipv6(
            src,
            target,
            IpNumber::IPV6_DESTINATION_OPTIONS,
            &ext_and_udp,
        );
        let probe_udp = ProbeKey::Udp {
            src_port: 42000,
            dst_port: 33434,
            checksum: 0xCAFE,
            payload: [0; UDP_PAYLOAD_LEN],
        };

        let te = make_icmpv6_error(
            router,
            src,
            Icmpv6Type::TimeExceeded(V6TimeExceededCode::HopLimitExceeded),
            &embedded,
        );
        assert_eq!(
            parse_reply_v6(&te, router, target, &probe_udp),
            Some(Reply::HopExpired {
                from: IpAddr::V6(router)
            })
        );

        let port_unreach = make_icmpv6_error(
            target,
            src,
            Icmpv6Type::DestinationUnreachable(V6DestUnreachableCode::Port),
            &embedded,
        );
        assert_eq!(
            parse_reply_v6(&port_unreach, target, target, &probe_udp),
            Some(Reply::DestinationReached {
                from: IpAddr::V6(target)
            })
        );

        // TCP SYN segment v6 + reply parsing.
        let syn_v6 = build_tcp_syn_segment_v6(src, target, 46000, 80, 0x5555_0001);
        let embedded_tcp = wrap_in_ipv6(src, target, IpNumber::TCP, syn_v6.get(..8).unwrap());
        let te_tcp = make_icmpv6_error(
            router,
            src,
            Icmpv6Type::TimeExceeded(V6TimeExceededCode::HopLimitExceeded),
            &embedded_tcp,
        );
        let probe_tcp = ProbeKey::Tcp {
            src_port: 46000,
            dst_port: 80,
            seq: Some(0x5555_0001),
        };
        assert_eq!(
            parse_reply_v6(&te_tcp, router, target, &probe_tcp),
            Some(Reply::HopExpired {
                from: IpAddr::V6(router)
            })
        );

        let mut sa = TcpHeader::new(80, 46000, 10, 65535);
        sa.syn = true;
        sa.ack = true;
        sa.acknowledgment_number = 0x5555_0002;
        assert_eq!(
            parse_tcp_reply_v6(&sa.to_bytes(), target, target, 46000, 80, 0x5555_0001),
            Some(Reply::DestinationReached {
                from: IpAddr::V6(target)
            })
        );
    }

    #[test]
    fn parse_functions_never_panic_on_truncated_inputs() {
        let target4 = Ipv4Addr::new(8, 8, 8, 8);
        let target6 = "2001:db8::8".parse::<Ipv6Addr>().unwrap();
        let probe_icmp = ProbeKey::Icmp { id: 1, seq: 1 };
        let probe_udp = ProbeKey::Udp {
            src_port: 40000,
            dst_port: 33434,
            checksum: 0x1234,
            payload: [1; UDP_PAYLOAD_LEN],
        };
        let probe_tcp = ProbeKey::Tcp {
            src_port: 40000,
            dst_port: 80,
            seq: Some(1),
        };
        for len in 0..64 {
            let short = vec![0u8; len];
            let _ = parse_reply(&short, target4, 1, 1);
            let _ = parse_reply_v4(&short, target4, &probe_udp);
            let _ = parse_reply_v4(&short, target4, &probe_tcp);
            let _ = parse_reply_v6(&short, target6, target6, &probe_icmp);
            let _ = parse_reply_v6(&short, target6, target6, &probe_udp);
            let _ = parse_reply_v6(&short, target6, target6, &probe_tcp);
            let _ = parse_tcp_reply_v4(&short, target4, 40000, 80, 1);
            let _ = parse_tcp_reply_v6(&short, target6, target6, 40000, 80, 1);
        }
    }

    #[test]
    fn parse_reply_rejects_bad_checksum_and_wrong_echo_source() {
        let target = Ipv4Addr::new(8, 8, 8, 8);
        let icmp = Icmpv4Header::with_checksum(
            Icmpv4Type::EchoReply(IcmpEchoHeader { id: 1, seq: 2 }),
            &[],
        )
        .to_bytes();

        let wrong_src = wrap_in_ipv4(Ipv4Addr::new(1, 2, 3, 4), target, IpNumber::ICMP, &icmp);
        assert_eq!(parse_reply(&wrong_src, target, 1, 2), None);

        let mut bad_csum = wrap_in_ipv4(target, Ipv4Addr::new(10, 0, 0, 1), IpNumber::ICMP, &icmp);
        if let Some(b) = bad_csum.get_mut(22) {
            *b ^= 0xFF;
        }
        assert_eq!(parse_reply(&bad_csum, target, 1, 2), None);

        let mut df = wrap_in_ipv4(target, Ipv4Addr::new(10, 0, 0, 1), IpNumber::ICMP, &icmp);
        if let Some(pair) = df.get_mut(6..8) {
            let bytes = if cfg!(target_os = "macos") {
                0x4000u16.to_ne_bytes()
            } else {
                0x4000u16.to_be_bytes()
            };
            pair.copy_from_slice(&bytes);
        }
        assert_eq!(
            parse_reply(&df, target, 1, 2),
            Some(Reply::DestinationReached {
                from: IpAddr::V4(target)
            })
        );
    }
}
