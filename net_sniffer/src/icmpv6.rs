use std::{net::IpAddr, sync::Arc};

use crate::{
    cli::{Args, ProtocolFilter},
    colors,
    flow::{FlowKey, FlowTable, Protocol},
    stats::Stats,
};

/// Parses and logs an ICMPv6 payload (payload after the IPv6 header).
pub fn handle_icmpv6(
    src: IpAddr,
    dst: IpAddr,
    payload: &[u8],
    args: &Args,
    stats: &Arc<Stats>,
    flows: &Arc<FlowTable>,
) {
    if !args.protocol_enabled(&ProtocolFilter::Icmpv6) {
        return;
    }

    if !args.host_allowed(src, dst) {
        return;
    }

    if payload.len() < 8 {
        return;
    }

    let icmp_type = *payload.first().expect("payload.len() >= 8 checked above");
    let code = *payload.get(1).expect("payload.len() >= 8 checked above");

    stats.icmpv6();

    flows.update(
        FlowKey::new(Protocol::Icmpv6, src, None, dst, None),
        payload.len(),
    );

    let name = match icmp_type {
        1 => "Destination Unreachable",
        2 => "Packet Too Big",
        3 => "Time Exceeded",
        4 => "Parameter Problem",

        128 => "Echo Request",
        129 => "Echo Reply",

        133 => "Router Solicitation",
        134 => "Router Advertisement",

        135 => "Neighbor Solicitation",
        136 => "Neighbor Advertisement",

        137 => "Redirect",

        130 => "MLD Query",
        131 => "MLD Report",
        132 => "MLD Done",

        _ => "Unknown",
    };

    println!(
        "{} {} → {} {} (code {})",
        colors::icmpv6("[ICMPv6]"),
        colors::address(src),
        colors::address(dst),
        name,
        code,
    );
}
