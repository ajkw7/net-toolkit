use std::net::IpAddr;

use etherparse::UdpHeaderSlice;

use crate::{
    cli::{Args, ProtocolFilter},
    colors,
    context::SniffContext,
    dhcp, dns,
    flow::{FlowKey, Protocol},
    quic, util,
};

/// Parses a UDP datagram, logs it (or hands off to a more specific
/// dissector), and updates flow tracking.
pub fn handle_udp(src: IpAddr, dst: IpAddr, packet: &[u8], args: &Args, ctx: &SniffContext) {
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

    let available = packet.len() - header_len;
    let raw_len = udp.length() as usize;
    if raw_len < header_len && !(src.is_ipv6() && raw_len == 0) {
        return;
    }
    let declared = if raw_len == 0 {
        available
    } else {
        raw_len - header_len
    };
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
    if dispatch_specific_protocol(endpoints, payload, args, ctx) {
        ctx.stats.udp();
        ctx.flows.update_with_dns(
            FlowKey::new(Protocol::Udp, src, Some(sport), dst, Some(dport)),
            payload.len(),
            &ctx.dns_cache,
        );
        if args.hex && !payload.is_empty() {
            util::hex_dump(payload, args.hex_limit);
        }

        return;
    }

    if !args.protocol_enabled(&ProtocolFilter::Udp) {
        return;
    }

    ctx.stats.udp();
    ctx.flows.update_with_dns(
        FlowKey::new(Protocol::Udp, src, Some(sport), dst, Some(dport)),
        payload.len(),
        &ctx.dns_cache,
    );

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
}

/// Tries each protocol-specific UDP dissector in turn; `true` if one
/// recognized and handled (and already counted/logged) the payload.
fn dispatch_specific_protocol(
    endpoints: quic::Endpoints,
    payload: &[u8],
    args: &Args,
    ctx: &SniffContext,
) -> bool {
    let quic::Endpoints {
        src,
        dst,
        sport,
        dport,
    } = endpoints;

    let is_dns = sport == 53 || dport == 53;
    if is_dns && dns::handle_dns(src, dst, payload, args, ctx) {
        return true;
    }

    let is_mdns = sport == 5353 || dport == 5353;
    if is_mdns && dns::handle_mdns(src, dst, payload, args, ctx) {
        return true;
    }

    let is_dhcp = matches!(sport, 67 | 68) || matches!(dport, 67 | 68);
    if is_dhcp && dhcp::handle_dhcp(src, dst, sport, dport, payload, args, &ctx.stats) {
        return true;
    }

    let is_quic_port = matches!(sport, 443 | 853 | 8443) || matches!(dport, 443 | 853 | 8443);
    let is_quic = is_quic_port || ctx.quic.recognizes_flow(src, sport, dst, dport);
    is_quic && quic::handle_quic(endpoints, payload, args, ctx)
}
