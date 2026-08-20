use std::sync::Arc;

use etherparse::ArpPacket;

use crate::{
    cli::{Args, ProtocolFilter},
    colors,
    stats::Stats,
    util::{ipv4_from_bytes, mac_from_bytes},
};

/// Parses and logs one ARP packet (payload after the Ethernet header).
pub fn handle_arp(packet: &[u8], args: &Args, stats: &Arc<Stats>) {
    if !args.protocol_enabled(&ProtocolFilter::Arp) {
        return;
    }

    let arp = match ArpPacket::from_slice(packet) {
        Ok(arp) => arp,
        Err(_) => return,
    };

    stats.arp();

    let src_ip = match ipv4_from_bytes(arp.sender_protocol_addr()) {
        Some(ip) => ip,
        None => return,
    };

    let dst_ip = match ipv4_from_bytes(arp.target_protocol_addr()) {
        Some(ip) => ip,
        None => return,
    };

    if !args.host_allowed(src_ip.into(), dst_ip.into()) {
        return;
    }

    let src_mac = match mac_from_bytes(arp.sender_hw_addr()) {
        Some(mac) => mac,
        None => return,
    };

    let dst_mac = match mac_from_bytes(arp.target_hw_addr()) {
        Some(mac) => mac,
        None => return,
    };

    let op = match arp.operation.0 {
        1 => "Request",
        2 => "Reply",
        x => return println!("[ARP] Unknown operation {}", x),
    };

    println!(
        "{} {} ({}) {} {} ({})",
        colors::arp("[ARP]"),
        src_ip,
        src_mac,
        op,
        dst_ip,
        dst_mac,
    );
}
