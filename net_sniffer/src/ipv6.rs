use std::{
    net::{IpAddr, Ipv6Addr},
    sync::Arc,
};

use etherparse::{IpNumber, Ipv6Extensions, Ipv6HeaderSlice};

use crate::{
    cli::Args, flow::FlowTable, icmpv6, quic::QuicConnectionTracker, stats::Stats, tcp, udp,
};

/// Parses an IPv6 packet (unwrapping extension headers) and dispatches its
/// payload to the matching transport handler.
pub fn handle_ipv6(
    packet: &[u8],
    args: &Args,
    stats: &Arc<Stats>,
    flows: &Arc<FlowTable>,
    quic_tracker: &QuicConnectionTracker,
) {
    let header = match Ipv6HeaderSlice::from_slice(packet) {
        Ok(h) => h,
        Err(_) => return,
    };

    let header_len = header.slice().len();

    if packet.len() < header_len {
        return;
    }

    // See the analogous comment in ipv4.rs: clamp to the header's
    // declared payload length so Ethernet minimum-frame padding
    // doesn't leak through as payload, falling back to whatever was
    // actually captured if the declared length exceeds it (truncated
    // capture).
    let available = packet.len() - header_len;
    let declared = header.payload_length() as usize;
    let clamped = declared.min(available);
    debug_assert!(
        clamped <= available,
        "IPv6 payload slice must never extend past the captured packet"
    );
    let payload = packet
        .get(header_len..header_len + clamped)
        .expect("clamped <= available checked above");

    let src = IpAddr::V6(Ipv6Addr::from(header.source()));
    let dst = IpAddr::V6(Ipv6Addr::from(header.destination()));

    stats.ipv6();

    if !args.host_allowed(src, dst) {
        return;
    }

    // Unwraps Hop-by-Hop/Routing/Destination-Options/Fragment/Auth headers;
    // without this, `header.next_header()` names the extension header
    // itself, not the real transport protocol. `Ipv6Extensions` (not
    // `Ipv6ExtensionsSlice`) specifically so `exts.fragment` exposes the
    // real fragment offset below — `Ipv6ExtensionsSlice` only keeps a
    // rolled-up "some fragment header fragments this payload" bool that's
    // true for the first fragment too, which does carry a real header.
    let (exts, next_header, payload) =
        match Ipv6Extensions::from_slice(header.next_header(), payload) {
            Ok((exts, next_header, rest)) => (exts, next_header, rest),
            Err(_) => return,
        };

    // Only a non-first fragment (offset != 0) lacks a transport header —
    // the first fragment (offset == 0, even with more_fragments set)
    // always carries the complete one, per RFC 8200. Mirrors ipv4.rs's
    // `fragments_offset().value() != 0` check.
    let fragment_offset = exts.fragment.map_or(0, |f| f.fragment_offset.value());
    if fragment_offset != 0 {
        if args.verbose {
            println!(
                "[IPv6] {} → {} fragment (offset={})",
                src, dst, fragment_offset
            );
        }
        return;
    }

    match next_header {
        IpNumber::TCP => {
            tcp::handle_tcp(src, dst, payload, args, stats, flows);
        }

        IpNumber::UDP => {
            udp::handle_udp(src, dst, payload, args, stats, flows, quic_tracker);
        }

        IpNumber::IPV6_ICMP => {
            icmpv6::handle_icmpv6(src, dst, payload, args, stats, flows);
        }

        proto => {
            if args.verbose {
                println!("[IPv6] {} → {} next={:?}", src, dst, proto);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_args() -> Args {
        Args {
            interface: None,
            host: None,
            port: None,
            max_packets: None,
            verbose: false,
            hex: false,
            hex_limit: 512,
            no_color: false,
            write: None,
            drop_privileges_to: None,
            protocols: Vec::new(),
        }
    }

    /// A minimal IPv6 header + UDP datagram, optionally preceded by an
    /// 8-byte Hop-by-Hop Options extension header.
    fn ipv6_udp_packet(with_hop_by_hop: bool) -> Vec<u8> {
        let udp_payload = b"hi";
        let udp_len = 8 + udp_payload.len();
        let ext_len = if with_hop_by_hop { 8 } else { 0 };

        let mut packet = Vec::new();

        // IPv6 fixed header
        packet.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]); // version/traffic class/flow label
        packet.extend_from_slice(&((ext_len + udp_len) as u16).to_be_bytes()); // payload_length
        packet.push(if with_hop_by_hop { 0 } else { 17 }); // next_header: Hop-by-Hop or UDP
        packet.push(64); // hop_limit
        packet.extend_from_slice(&[0u8; 16]); // source
        packet.extend_from_slice(&[0u8; 16]); // destination

        if with_hop_by_hop {
            packet.push(17); // next_header: UDP
            packet.push(0); // hdr_ext_len: (0+1)*8 = 8 bytes total
            packet.extend_from_slice(&[0u8; 6]); // padding
        }

        packet.extend_from_slice(&1234u16.to_be_bytes()); // source port
        packet.extend_from_slice(&80u16.to_be_bytes()); // dest port
        packet.extend_from_slice(&(udp_len as u16).to_be_bytes()); // length
        packet.extend_from_slice(&[0u8; 2]); // checksum (unchecked)
        packet.extend_from_slice(udp_payload);

        packet
    }

    #[test]
    fn plain_udp_reaches_udp_dispatch() {
        let stats = Arc::new(Stats::new());
        let flows = Arc::new(FlowTable::new());
        let quic_tracker = QuicConnectionTracker::new();
        let args = test_args();

        handle_ipv6(
            &ipv6_udp_packet(false),
            &args,
            &stats,
            &flows,
            &quic_tracker,
        );

        assert_eq!(stats.udp_count(), 1);
    }

    #[test]
    fn udp_behind_a_hop_by_hop_header_still_reaches_udp_dispatch() {
        let stats = Arc::new(Stats::new());
        let flows = Arc::new(FlowTable::new());
        let quic_tracker = QuicConnectionTracker::new();
        let args = test_args();

        handle_ipv6(&ipv6_udp_packet(true), &args, &stats, &flows, &quic_tracker);

        assert_eq!(stats.udp_count(), 1);
    }

    /// An IPv6 packet with a Fragment extension header (RFC 8200 §4.5):
    /// `next_header(1) | reserved(1) | offset(13 bits)+res(2 bits)+M(1 bit)
    /// as u16 BE | identification(4 bytes)`, followed by `body` (a real UDP
    /// header for the first fragment, or arbitrary continuation bytes).
    fn ipv6_fragment_packet(offset_units: u16, more_fragments: bool, body: &[u8]) -> Vec<u8> {
        let mut packet = Vec::new();

        packet.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
        packet.extend_from_slice(&((8 + body.len()) as u16).to_be_bytes()); // payload_length
        packet.push(44); // next_header: Fragment
        packet.push(64); // hop_limit
        packet.extend_from_slice(&[0u8; 16]); // source
        packet.extend_from_slice(&[0u8; 16]); // destination

        packet.push(17); // fragment header next_header: UDP
        packet.push(0); // reserved
        let offset_and_flags = (offset_units << 3) | u16::from(more_fragments);
        packet.extend_from_slice(&offset_and_flags.to_be_bytes());
        packet.extend_from_slice(&0u32.to_be_bytes()); // identification

        packet.extend_from_slice(body);

        packet
    }

    #[test]
    fn first_ipv6_fragment_still_reaches_udp_dispatch() {
        let stats = Arc::new(Stats::new());
        let flows = Arc::new(FlowTable::new());
        let quic_tracker = QuicConnectionTracker::new();
        let args = test_args();

        let udp_payload = b"hi";
        let udp_len = 8 + udp_payload.len();
        let mut udp_header = Vec::new();
        udp_header.extend_from_slice(&1234u16.to_be_bytes());
        udp_header.extend_from_slice(&80u16.to_be_bytes());
        udp_header.extend_from_slice(&(udp_len as u16).to_be_bytes());
        udp_header.extend_from_slice(&[0u8; 2]);
        udp_header.extend_from_slice(udp_payload);

        // offset=0, more_fragments=true: the first of several fragments,
        // which per RFC 8200 always carries the complete transport header.
        handle_ipv6(
            &ipv6_fragment_packet(0, true, &udp_header),
            &args,
            &stats,
            &flows,
            &quic_tracker,
        );

        assert_eq!(
            stats.udp_count(),
            1,
            "the first fragment carries a real UDP header and must be dissected"
        );
    }

    #[test]
    fn continuation_ipv6_fragment_is_not_dissected_as_udp() {
        let stats = Arc::new(Stats::new());
        let flows = Arc::new(FlowTable::new());
        let quic_tracker = QuicConnectionTracker::new();
        let args = test_args();

        // offset=1 (8 bytes in): a continuation fragment carrying raw
        // payload bytes, not a UDP header — must not be dissected as one.
        handle_ipv6(
            &ipv6_fragment_packet(1, false, &[0u8; 8]),
            &args,
            &stats,
            &flows,
            &quic_tracker,
        );

        assert_eq!(stats.udp_count(), 0);
    }
}
