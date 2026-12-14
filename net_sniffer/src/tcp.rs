use std::{net::IpAddr, sync::Arc};

use etherparse::TcpHeaderSlice;

use crate::{
    cli::{Args, ProtocolFilter},
    colors,
    flow::{FlowKey, FlowTable, Protocol},
    http,
    stats::Stats,
    tls, util,
};

/// Parses a TCP segment, logs it (or hands off to HTTP/TLS dissection), and updates flow tracking.
pub fn handle_tcp(
    src: IpAddr,
    dst: IpAddr,
    packet: &[u8],
    args: &Args,
    stats: &Arc<Stats>,
    flows: &Arc<FlowTable>,
) {
    if !args.protocol_enabled(&ProtocolFilter::Tcp)
        && !args.protocol_enabled(&ProtocolFilter::Http)
        && !args.protocol_enabled(&ProtocolFilter::Tls)
    {
        return;
    }

    let tcp = match TcpHeaderSlice::from_slice(packet) {
        Ok(h) => h,
        Err(_) => return,
    };

    let header_len = tcp.slice().len();

    if packet.len() < header_len {
        return;
    }

    let payload = packet
        .get(header_len..)
        .expect("packet.len() >= header_len checked above");

    let sport = tcp.source_port();
    let dport = tcp.destination_port();

    if !args.port_allowed(sport, dport) {
        return;
    }

    if dispatch_specific_protocol(src, dst, sport, dport, payload, args, stats) {
        stats.tcp();
        flows.update(
            FlowKey::new(Protocol::Tcp, src, Some(sport), dst, Some(dport)),
            payload.len(),
        );
        if args.hex && !payload.is_empty() {
            util::hex_dump(payload, args.hex_limit);
        }

        return;
    }

    if !args.protocol_enabled(&ProtocolFilter::Tcp) {
        return;
    }

    stats.tcp();
    flows.update(
        FlowKey::new(Protocol::Tcp, src, Some(sport), dst, Some(dport)),
        payload.len(),
    );

    // Ignore pure ACK packets unless verbose
    if !args.verbose && payload.is_empty() && tcp.ack() && !tcp.syn() && !tcp.fin() && !tcp.rst() {
        return;
    }

    let tag = if sport == 443 || dport == 443 {
        colors::https("[TCP]")
    } else if sport == 22 || dport == 22 {
        colors::ssh("[TCP]")
    } else {
        colors::tcp("[TCP]")
    };

    let flags = tcp_flags_byte(&tcp);

    println!(
        "{} {}:{} → {}:{} [{}] len={} seq={}{}",
        tag,
        colors::address(src),
        sport,
        colors::address(dst),
        dport,
        util::tcp_flags(flags),
        payload.len(),
        tcp.sequence_number(),
        if tcp.ack() {
            format!(" ack={}", tcp.acknowledgment_number())
        } else {
            String::new()
        }
    );

    if args.hex && !payload.is_empty() {
        util::hex_dump(payload, args.hex_limit);
    }
}

/// Tries each protocol-specific TCP dissector in turn (HTTP, then TLS, on
/// their well-known ports); `true` if one recognized and handled (already
/// counted/logged) the payload. Mirrors `udp.rs`'s
/// `dispatch_specific_protocol`.
fn dispatch_specific_protocol(
    src: IpAddr,
    dst: IpAddr,
    sport: u16,
    dport: u16,
    payload: &[u8],
    args: &Args,
    stats: &Arc<Stats>,
) -> bool {
    let is_http = sport == 80 || dport == 80 || sport == 8080 || dport == 8080;
    if is_http && http::handle_http(src, dst, sport, dport, payload, args, stats) {
        return true;
    }

    let is_tls = sport == 443 || dport == 443;
    if is_tls && tls::handle_tls(src, dst, sport, dport, payload, args, stats) {
        return true;
    }

    false
}

fn tcp_flags_byte(tcp: &TcpHeaderSlice) -> u8 {
    let mut flags = 0u8;

    if tcp.fin() {
        flags |= 0x01;
    }

    if tcp.syn() {
        flags |= 0x02;
    }

    if tcp.rst() {
        flags |= 0x04;
    }

    if tcp.psh() {
        flags |= 0x08;
    }

    if tcp.ack() {
        flags |= 0x10;
    }

    if tcp.urg() {
        flags |= 0x20;
    }

    if tcp.ece() {
        flags |= 0x40;
    }

    if tcp.cwr() {
        flags |= 0x80;
    }

    flags
}
