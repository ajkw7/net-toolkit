//! ICMPv4 Echo Request/Reply/Time Exceeded wire format (RFC 792), built
//! and parsed via `etherparse`'s already-verified ICMPv4 codec — this
//! module only decides *which* fields to send and how to interpret a
//! reply, not the byte layout or checksum algorithm itself.

use etherparse::icmpv4::TimeExceededCode;
use etherparse::{IcmpEchoHeader, Icmpv4Header, Icmpv4Type, Ipv4HeaderSlice};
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
fn embedded_request_matches(icmp_body: &[u8], expected_id: u16, expected_seq: u16) -> Option<()> {
    let embedded = icmp_body.get(Icmpv4Header::MIN_LEN..)?;
    let embedded_ip = Ipv4HeaderSlice::from_slice(embedded).ok()?;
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
/// `expected_id`/`expected_seq` — `None` if `raw` is too short to be a
/// real IP+ICMP datagram, or if it's unrelated to our probe (a stray
/// ICMP message from something else on the network, or a Time
/// Exceeded/Destination Unreachable whose embedded original packet
/// doesn't carry a matching id/seq).
///
/// Every parse step returns `Option`/`Result`, never indexes past a
/// checked length — this reads untrusted bytes from the network, not
/// data we produced ourselves.
pub fn parse_reply(raw: &[u8], expected_id: u16, expected_seq: u16) -> Option<Reply> {
    let ip = Ipv4HeaderSlice::from_slice(raw).ok()?;
    let from = ip.source_addr();
    let icmp = raw.get(ip.slice().len()..)?;
    let icmp_type = Icmpv4Header::from_slice(icmp).ok()?.0.icmp_type;

    match icmp_type {
        Icmpv4Type::EchoReply(echo) if echo.id == expected_id && echo.seq == expected_seq => {
            Some(Reply::DestinationReached { from })
        }
        Icmpv4Type::TimeExceeded(TimeExceededCode::TtlExceededInTransit) => {
            embedded_request_matches(icmp, expected_id, expected_seq)
                .map(|()| Reply::HopExpired { from })
        }
        Icmpv4Type::DestinationUnreachable(_) => {
            embedded_request_matches(icmp, expected_id, expected_seq)
                .map(|()| Reply::DestinationUnreachable { from })
        }
        _ => None,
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
    fn wrap_in_ipv4(source: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
        let payload_len = u16::try_from(payload.len()).unwrap();
        let mut header = Ipv4Header::new(
            payload_len,
            64,
            IpNumber::ICMP,
            source.octets(),
            [10, 0, 0, 1],
        )
        .unwrap();
        header.header_checksum = header.calc_header_checksum();
        let mut out = header.to_bytes().to_vec();
        out.extend_from_slice(payload);
        out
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
            parse_reply(&raw, 1, 2),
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

        assert_eq!(parse_reply(&raw, 1, 99), None);
    }

    #[test]
    fn parse_reply_recognizes_a_matching_time_exceeded() {
        let original_request = build_echo_request(5, 9);
        let embedded = wrap_in_ipv4(Ipv4Addr::new(192, 168, 1, 1), &original_request);

        let time_exceeded = Icmpv4Header::with_checksum(
            Icmpv4Type::TimeExceeded(TimeExceededCode::TtlExceededInTransit),
            &embedded,
        )
        .to_bytes();
        let mut icmp_message = time_exceeded.to_vec();
        icmp_message.extend_from_slice(&embedded);

        let raw = wrap_in_ipv4(Ipv4Addr::new(192, 168, 1, 1), &icmp_message);

        assert_eq!(
            parse_reply(&raw, 5, 9),
            Some(Reply::HopExpired {
                from: Ipv4Addr::new(192, 168, 1, 1)
            })
        );
    }

    #[test]
    fn parse_reply_recognizes_a_matching_destination_unreachable() {
        let original_request = build_echo_request(5, 9);
        let embedded = wrap_in_ipv4(Ipv4Addr::new(192, 168, 1, 1), &original_request);

        let dest_unreachable = Icmpv4Header::with_checksum(
            Icmpv4Type::DestinationUnreachable(DestUnreachableHeader::Host),
            &embedded,
        )
        .to_bytes();
        let mut icmp_message = dest_unreachable.to_vec();
        icmp_message.extend_from_slice(&embedded);

        let raw = wrap_in_ipv4(Ipv4Addr::new(192, 168, 1, 1), &icmp_message);

        assert_eq!(
            parse_reply(&raw, 5, 9),
            Some(Reply::DestinationUnreachable {
                from: Ipv4Addr::new(192, 168, 1, 1)
            })
        );
    }

    /// Regression test: a Destination Unreachable's embedded original
    /// packet must be checked against `expected_id`/`expected_seq` the
    /// same way a Time Exceeded's is — otherwise a stray Destination
    /// Unreachable belonging to a completely different probe (a
    /// different TTL's, or another process's ICMP traffic on the same
    /// raw socket) would be wrongly credited to whichever probe happens
    /// to be waiting when it arrives, ending the trace on unrelated
    /// input instead of its own probe's real outcome.
    #[test]
    fn parse_reply_ignores_a_destination_unreachable_for_a_different_probe() {
        let original_request = build_echo_request(5, 9);
        let embedded = wrap_in_ipv4(Ipv4Addr::new(192, 168, 1, 1), &original_request);

        let dest_unreachable = Icmpv4Header::with_checksum(
            Icmpv4Type::DestinationUnreachable(DestUnreachableHeader::Host),
            &embedded,
        )
        .to_bytes();
        let mut icmp_message = dest_unreachable.to_vec();
        icmp_message.extend_from_slice(&embedded);

        let raw = wrap_in_ipv4(Ipv4Addr::new(192, 168, 1, 1), &icmp_message);

        // Embedded probe was id=5/seq=9; a different in-flight probe
        // (id=5/seq=99) must not match it.
        assert_eq!(parse_reply(&raw, 5, 99), None);
    }

    #[test]
    fn parse_reply_never_panics_on_truncated_input() {
        for len in 0..40 {
            let short = vec![0u8; len];
            let _ = parse_reply(&short, 1, 1);
        }
    }
}
