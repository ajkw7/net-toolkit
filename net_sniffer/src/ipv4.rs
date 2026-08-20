use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
};

use etherparse::{IpNumber, Ipv4HeaderSlice};

use crate::{
    cli::Args, flow::FlowTable, icmp, quic::QuicConnectionTracker, stats::Stats, tcp, udp,
};

pub fn handle_ipv4(
    packet: &[u8],
    args: &Args,
    stats: &Arc<Stats>,
    flows: &Arc<FlowTable>,
    quic_tracker: &QuicConnectionTracker,
) {
    let header = match Ipv4HeaderSlice::from_slice(packet) {
        Ok(h) => h,
        Err(_) => return,
    };

    let header_len = header.slice().len();

    if packet.len() < header_len {
        return;
    }

    // `&packet[header_len..]` alone would include any link-layer
    // padding the NIC/driver added to pad short frames up to the
    // Ethernet minimum, which isn't part of the IP payload — clamp to
    // the header's declared total length instead (falling back to
    // whatever was actually captured if that field looks bogus, or if
    // a truncated capture has fewer bytes than it declares).
    let available = packet.len() - header_len;
    let declared = header
        .payload_len()
        .map(|n| n as usize)
        .unwrap_or(available);
    let clamped = declared.min(available);
    debug_assert!(
        clamped <= available,
        "IPv4 payload slice must never extend past the captured packet"
    );
    let payload = packet
        .get(header_len..header_len + clamped)
        .expect("clamped <= available checked above");

    let src = IpAddr::V4(Ipv4Addr::from(header.source()));
    let dst = IpAddr::V4(Ipv4Addr::from(header.destination()));

    stats.ipv4();

    if !args.host_allowed(src, dst) {
        return;
    }

    // Non-first fragments carry no transport header; parsing them as one
    // fabricates bogus packets/flows from raw payload bytes.
    if header.fragments_offset().value() != 0 {
        if args.verbose {
            println!(
                "[IPv4] {} → {} fragment (offset={})",
                src,
                dst,
                header.fragments_offset().value()
            );
        }
        return;
    }

    match header.protocol() {
        IpNumber::TCP => {
            tcp::handle_tcp(src, dst, payload, args, stats, flows);
        }

        IpNumber::UDP => {
            udp::handle_udp(src, dst, payload, args, stats, flows, quic_tracker);
        }

        IpNumber::ICMP => {
            icmp::handle_icmp(src, dst, payload, args, stats, flows);
        }

        other => {
            if args.verbose {
                println!("[IPv4] {} → {} proto={:?}", src, dst, other);
            }
        }
    }
}
