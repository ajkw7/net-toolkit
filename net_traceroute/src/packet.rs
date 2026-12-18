//! ICMPv4 Echo Request/Reply/Time Exceeded wire format (RFC 792), built
//! and parsed via `etherparse`'s already-verified ICMPv4 codec — this
//! module only decides *which* fields to send and how to interpret a
//! reply, not the byte layout or checksum algorithm itself.

use etherparse::icmpv4::TimeExceededCode;
use etherparse::{IcmpEchoHeader, Icmpv4Header, Icmpv4Type, IpNumber, Ipv4HeaderSlice};
use std::net::Ipv4Addr;

/// Builds the bytes of an ICMPv4 Echo Request (RFC 792) with no data
/// payload — just enough to carry `id`/`seq` for matching a reply back
/// to the probe that sent it. Sent on a raw socket without `IP_HDRINCL`,
/// so the kernel supplies the IP header (and honors the TTL socket
/// option) itself.
pub fn build_echo_request(id: u16, seq: u16) -> Vec<u8> {
    let header =
        Icmpv4Header::with_checksum(Icmpv4Type::EchoRequest(IcmpEchoHeader { id, seq }), &[]);
    header.to_bytes().to_vec()
}

/// What a raw ICMP socket read turned out to be, once matched against
/// the probe that's waiting for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    /// A router along the path replied with Time Exceeded (RFC 792):
    /// this probe's TTL expired at `from`, which is that hop's address.
    HopExpired { from: Ipv4Addr },
    /// The destination itself replied with Echo Reply: the trace is done.
    DestinationReached { from: Ipv4Addr },
    /// The destination (or a router in front of it) reported it's
    /// unreachable (RFC 792 Destination Unreachable) rather than timing
    /// out — worth surfacing distinctly, since it means "stop", not
    /// "try more hops."
    DestinationUnreachable { from: Ipv4Addr },
}

/// Both Time Exceeded and Destination Unreachable messages (RFC 792)
/// share the same layout after their common 8-byte ICMP header: the
/// embedded original IP header followed by the first bytes of the
/// original datagram — here, our own Echo Request. Returns `true` only
/// if that embedded request's `id`/`seq` match the probe we're waiting
/// for, so a stray ICMP error unrelated to this probe (e.g. a late
/// message from an earlier TTL, or another process's traffic on the
/// same raw socket) is never mistaken for this one's reply.
fn embedded_request_matches(
    icmp_body: &[u8],
    expected_target: Ipv4Addr,
    expected_id: u16,
    expected_seq: u16,
) -> Option<()> {
    let embedded = icmp_body.get(Icmpv4Header::MIN_LEN..)?;
    let embedded_ip = Ipv4HeaderSlice::from_slice(embedded).ok()?;
    if embedded_ip.protocol() != IpNumber::ICMP
        || embedded_ip.is_fragmenting_payload()
        || embedded_ip.destination_addr() != expected_target
    {
        return None;
    }
    let embedded_icmp = embedded.get(embedded_ip.slice().len()..)?;
    let (embedded_header, _) = Icmpv4Header::from_slice(embedded_icmp).ok()?;
    match embedded_header.icmp_type {
        Icmpv4Type::EchoRequest(echo) if echo.id == expected_id && echo.seq == expected_seq => {
            Some(())
        }
        _ => None,
    }
}

/// Parses one raw-socket read (a full IP datagram: IP header + ICMP
/// message) and reports what it means for the probe identified by
/// `expected_target`/`expected_id`/`expected_seq`.
pub fn parse_reply(
    raw: &[u8],
    expected_target: Ipv4Addr,
    expected_id: u16,
    expected_seq: u16,
) -> Option<Reply> {
    let ip = Ipv4HeaderSlice::from_slice(raw).ok()?;
    if ip.protocol() != IpNumber::ICMP || is_fragmented(raw, &ip) {
        return None;
    }
    let from = ip.source_addr();
    let ihl = ip.slice().len();
    let icmp = slice_icmp_payload(raw, ihl, &ip)?;
    let (header, payload) = Icmpv4Header::from_slice(icmp).ok()?;
    let expected = Icmpv4Header::with_checksum(header.icmp_type.clone(), payload);
    if header.checksum != expected.checksum {
        return None;
    }

    match header.icmp_type {
        Icmpv4Type::EchoReply(echo)
            if from == expected_target && echo.id == expected_id && echo.seq == expected_seq =>
        {
            Some(Reply::DestinationReached { from })
        }
        Icmpv4Type::TimeExceeded(TimeExceededCode::TtlExceededInTransit) => {
            embedded_request_matches(icmp, expected_target, expected_id, expected_seq)
                .map(|()| Reply::HopExpired { from })
        }
        Icmpv4Type::DestinationUnreachable(_) => {
            embedded_request_matches(icmp, expected_target, expected_id, expected_seq)
                .map(|()| Reply::DestinationUnreachable { from })
        }
        _ => None,
    }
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

fn slice_icmp_payload<'a>(raw: &'a [u8], ihl: usize, ip: &Ipv4HeaderSlice<'_>) -> Option<&'a [u8]> {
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
    use etherparse::icmpv4::DestUnreachableHeader;
    use etherparse::{IpNumber, Ipv4Header};

    #[test]
    fn build_echo_request_round_trips_through_the_parser() {
        let bytes = build_echo_request(0x1234, 7);
        let (header, rest) = Icmpv4Header::from_slice(&bytes).unwrap();
        assert_eq!(
            header.icmp_type,
            Icmpv4Type::EchoRequest(IcmpEchoHeader { id: 0x1234, seq: 7 })
        );
        assert!(rest.is_empty());
    }

    /// A minimal IPv4 header in front of `payload`, matching what a raw
    /// ICMP socket hands back on receive (IP header + ICMP message).
    fn wrap_in_ipv4_dst(source: Ipv4Addr, destination: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
        let payload_len = u16::try_from(payload.len()).unwrap();
        let mut header = Ipv4Header::new(
            payload_len,
            64,
            IpNumber::ICMP,
            source.octets(),
            destination.octets(),
        )
        .unwrap();
        header.header_checksum = header.calc_header_checksum();
        let mut out = header.to_bytes().to_vec();
        out.extend_from_slice(payload);
        out
    }

    fn wrap_in_ipv4(source: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
        wrap_in_ipv4_dst(source, Ipv4Addr::new(10, 0, 0, 1), payload)
    }

    #[test]
    fn parse_reply_recognizes_a_matching_echo_reply() {
        let icmp = Icmpv4Header::with_checksum(
            Icmpv4Type::EchoReply(IcmpEchoHeader { id: 1, seq: 2 }),
            &[],
        )
        .to_bytes();
        let raw = wrap_in_ipv4(Ipv4Addr::new(8, 8, 8, 8), &icmp);

        assert_eq!(
            parse_reply(&raw, Ipv4Addr::new(8, 8, 8, 8), 1, 2),
            Some(Reply::DestinationReached {
                from: Ipv4Addr::new(8, 8, 8, 8)
            })
        );
    }

    #[test]
    fn parse_reply_ignores_an_echo_reply_for_a_different_probe() {
        let icmp = Icmpv4Header::with_checksum(
            Icmpv4Type::EchoReply(IcmpEchoHeader { id: 1, seq: 2 }),
            &[],
        )
        .to_bytes();
        let raw = wrap_in_ipv4(Ipv4Addr::new(8, 8, 8, 8), &icmp);

        assert_eq!(parse_reply(&raw, Ipv4Addr::new(8, 8, 8, 8), 1, 99), None);
    }

    #[test]
    fn parse_reply_recognizes_a_matching_time_exceeded() {
        let target = Ipv4Addr::new(8, 8, 8, 8);
        let original_request = build_echo_request(5, 9);
        let embedded = wrap_in_ipv4_dst(Ipv4Addr::new(192, 168, 1, 1), target, &original_request);

        let time_exceeded = Icmpv4Header::with_checksum(
            Icmpv4Type::TimeExceeded(TimeExceededCode::TtlExceededInTransit),
            &embedded,
        )
        .to_bytes();
        let mut icmp_message = time_exceeded.to_vec();
        icmp_message.extend_from_slice(&embedded);

        let raw = wrap_in_ipv4(Ipv4Addr::new(192, 168, 1, 1), &icmp_message);

        assert_eq!(
            parse_reply(&raw, target, 5, 9),
            Some(Reply::HopExpired {
                from: Ipv4Addr::new(192, 168, 1, 1)
            })
        );
        // Embedded destination mismatch must be ignored.
        assert_eq!(parse_reply(&raw, Ipv4Addr::new(1, 1, 1, 1), 5, 9), None);
    }

    #[test]
    fn parse_reply_recognizes_a_matching_destination_unreachable() {
        let target = Ipv4Addr::new(8, 8, 8, 8);
        let original_request = build_echo_request(5, 9);
        let embedded = wrap_in_ipv4_dst(Ipv4Addr::new(192, 168, 1, 1), target, &original_request);

        let dest_unreachable = Icmpv4Header::with_checksum(
            Icmpv4Type::DestinationUnreachable(DestUnreachableHeader::Host),
            &embedded,
        )
        .to_bytes();
        let mut icmp_message = dest_unreachable.to_vec();
        icmp_message.extend_from_slice(&embedded);

        let raw = wrap_in_ipv4(Ipv4Addr::new(192, 168, 1, 1), &icmp_message);

        assert_eq!(
            parse_reply(&raw, target, 5, 9),
            Some(Reply::DestinationUnreachable {
                from: Ipv4Addr::new(192, 168, 1, 1)
            })
        );
    }

    #[test]
    fn parse_reply_ignores_a_destination_unreachable_for_a_different_probe() {
        let target = Ipv4Addr::new(8, 8, 8, 8);
        let original_request = build_echo_request(5, 9);
        let embedded = wrap_in_ipv4_dst(Ipv4Addr::new(192, 168, 1, 1), target, &original_request);

        let dest_unreachable = Icmpv4Header::with_checksum(
            Icmpv4Type::DestinationUnreachable(DestUnreachableHeader::Host),
            &embedded,
        )
        .to_bytes();
        let mut icmp_message = dest_unreachable.to_vec();
        icmp_message.extend_from_slice(&embedded);

        let raw = wrap_in_ipv4(Ipv4Addr::new(192, 168, 1, 1), &icmp_message);

        assert_eq!(parse_reply(&raw, target, 5, 99), None);
    }

    #[test]
    fn parse_reply_rejects_fragmented_and_non_icmp_packets() {
        let icmp = Icmpv4Header::with_checksum(
            Icmpv4Type::EchoReply(IcmpEchoHeader { id: 1, seq: 2 }),
            &[],
        )
        .to_bytes();
        let mut frag = wrap_in_ipv4(Ipv4Addr::new(8, 8, 8, 8), &icmp);
        // Set fragment offset = 1 (bytes 6..8).
        if let Some(b) = frag.get_mut(7) {
            *b = 1;
        }
        assert_eq!(parse_reply(&frag, Ipv4Addr::new(8, 8, 8, 8), 1, 2), None);

        let mut non_icmp = wrap_in_ipv4(Ipv4Addr::new(8, 8, 8, 8), &icmp);
        // Protocol = UDP (17) at byte 9.
        if let Some(b) = non_icmp.get_mut(9) {
            *b = 17;
        }
        assert_eq!(
            parse_reply(&non_icmp, Ipv4Addr::new(8, 8, 8, 8), 1, 2),
            None
        );
    }

    #[test]
    fn parse_reply_never_panics_on_truncated_input() {
        for len in 0..40 {
            let short = vec![0u8; len];
            let _ = parse_reply(&short, Ipv4Addr::new(8, 8, 8, 8), 1, 1);
        }
    }

    #[test]
    fn parse_reply_rejects_bad_checksum_mf_zero_and_wrong_echo_source() {
        let target = Ipv4Addr::new(8, 8, 8, 8);
        let icmp = Icmpv4Header::with_checksum(
            Icmpv4Type::EchoReply(IcmpEchoHeader { id: 1, seq: 2 }),
            &[],
        )
        .to_bytes();

        // Wrong source IP on EchoReply rejected directly by parse_reply.
        let wrong_src = wrap_in_ipv4(Ipv4Addr::new(1, 2, 3, 4), &icmp);
        assert_eq!(parse_reply(&wrong_src, target, 1, 2), None);

        // Corrupt ICMP checksum.
        let mut bad_csum = wrap_in_ipv4(target, &icmp);
        if let Some(b) = bad_csum.get_mut(22) {
            *b ^= 0xFF;
        }
        assert_eq!(parse_reply(&bad_csum, target, 1, 2), None);

        // DF=1 accepted.
        let mut df = wrap_in_ipv4(target, &icmp);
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
            Some(Reply::DestinationReached { from: target })
        );
    }
}
