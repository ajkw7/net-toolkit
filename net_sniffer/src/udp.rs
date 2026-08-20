use std::{net::IpAddr, sync::Arc};

use etherparse::UdpHeaderSlice;

use crate::{
    cli::{Args, ProtocolFilter},
    colors, dhcp, dns,
    flow::{FlowKey, FlowTable, Protocol},
    quic::{self, QuicConnectionTracker},
    stats::Stats,
    util,
};

/// Parses a UDP datagram, logs it (or hands off to a more specific
/// dissector), and updates flow tracking.
pub fn handle_udp(
    src: IpAddr,
    dst: IpAddr,
    packet: &[u8],
    args: &Args,
    stats: &Arc<Stats>,
    flows: &Arc<FlowTable>,
    quic_tracker: &QuicConnectionTracker,
) {
    if !args.protocol_enabled(&ProtocolFilter::Udp)
        && !args.protocol_enabled(&ProtocolFilter::Dns)
        && !args.protocol_enabled(&ProtocolFilter::Mdns)
        && !args.protocol_enabled(&ProtocolFilter::Dhcp)
        && !args.protocol_enabled(&ProtocolFilter::Quic)
    {
        return;
    }

    let udp = match UdpHeaderSlice::from_slice(packet) {
        Ok(h) => h,
        Err(_) => return,
    };

    let header_len = udp.slice().len();

    if packet.len() < header_len {
        return;
    }

    // `udp.length()` is UDP's own declared length (header + payload,
    // per RFC 768) — clamp to it so trailing bytes left over in the
    // already-IP-clamped payload (e.g. a malformed/padded datagram)
    // don't get printed/hex-dumped/counted as if they belonged to this
    // UDP packet. `saturating_sub` + `.min(available)` handle a
    // declared length that's implausibly short (shorter than the
    // 8-byte header) or longer than what's actually left in the
    // buffer (truncated capture) without panicking.
    let available = packet.len() - header_len;
    let declared = (udp.length() as usize).saturating_sub(header_len);
    let clamped = declared.min(available);
    debug_assert!(
        clamped <= available,
        "UDP payload slice must never extend past the captured packet"
    );
    let payload = packet
        .get(header_len..header_len + clamped)
        .expect("clamped <= available checked above");

    let sport = udp.source_port();
    let dport = udp.destination_port();

    if !args.port_allowed(sport, dport) {
        return;
    }

    let endpoints = quic::Endpoints {
        src,
        dst,
        sport,
        dport,
    };
    if dispatch_specific_protocol(endpoints, payload, args, stats, quic_tracker) {
        flows.update(
            FlowKey::new(Protocol::Udp, src, Some(sport), dst, Some(dport)),
            payload.len(),
        );

        return;
    }

    if !args.protocol_enabled(&ProtocolFilter::Udp) {
        return;
    }

    stats.udp();

    // Hide multicast discovery noise
    if !args.verbose && (matches!(sport, 5353 | 5355) || matches!(dport, 5353 | 5355)) {
        return;
    }

    println!(
        "{} {}:{} → {}:{} len={}",
        colors::udp("[UDP]"),
        colors::address(src),
        sport,
        colors::address(dst),
        dport,
        payload.len(),
    );

    if args.hex && !payload.is_empty() {
        util::hex_dump(payload, args.hex_limit);
    }

    flows.update(
        FlowKey::new(Protocol::Udp, src, Some(sport), dst, Some(dport)),
        payload.len(),
    );
}

/// Tries each protocol-specific UDP dissector in turn; `true` if one
/// recognized and handled (and already counted/logged) the payload.
fn dispatch_specific_protocol(
    endpoints: quic::Endpoints,
    payload: &[u8],
    args: &Args,
    stats: &Arc<Stats>,
    quic_tracker: &QuicConnectionTracker,
) -> bool {
    let quic::Endpoints {
        src,
        dst,
        sport,
        dport,
    } = endpoints;

    let is_dns = sport == 53 || dport == 53;
    if is_dns && dns::handle_dns(src, dst, payload, args, stats) {
        return true;
    }

    let is_mdns = sport == 5353 || dport == 5353;
    if is_mdns && dns::handle_mdns(src, dst, payload, args, stats) {
        return true;
    }

    let is_dhcp = matches!(sport, 67 | 68) || matches!(dport, 67 | 68);
    if is_dhcp && dhcp::handle_dhcp(src, dst, sport, dport, payload, args, stats) {
        return true;
    }

    let is_quic = sport == 443 || dport == 443;
    if is_quic && quic::handle_quic(endpoints, payload, args, stats, quic_tracker) {
        return true;
    }

    false
}
