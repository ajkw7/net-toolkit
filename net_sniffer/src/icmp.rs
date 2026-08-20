use std::{net::IpAddr, sync::Arc};

use crate::{
    cli::{Args, ProtocolFilter},
    colors,
    flow::{FlowKey, FlowTable, Protocol},
    stats::Stats,
};

/// Parses and logs an ICMP payload (payload after the IPv4 header).
pub fn handle_icmp(
    src: IpAddr,
    dst: IpAddr,
    payload: &[u8],
    args: &Args,
    stats: &Arc<Stats>,
    flows: &Arc<FlowTable>,
) {
    if !args.protocol_enabled(&ProtocolFilter::Icmp) {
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

    stats.icmp();

    flows.update(
        FlowKey::new(Protocol::Icmp, src, None, dst, None),
        payload.len(),
    );

    let name = match icmp_type {
        0 => "Echo Reply",
        3 => "Destination Unreachable",
        4 => "Source Quench",
        5 => "Redirect",
        8 => "Echo Request",
        9 => "Router Advertisement",
        10 => "Router Solicitation",
        11 => "Time Exceeded",
        12 => "Parameter Problem",
        13 => "Timestamp Request",
        14 => "Timestamp Reply",
        _ => "Unknown",
    };

    println!(
        "{} {} → {} {} (code {})",
        colors::icmp("[ICMP]"),
        colors::address(src),
        colors::address(dst),
        name,
        code,
    );
}
