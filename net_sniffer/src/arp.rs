use std::sync::Arc;

use etherparse::{ArpHardwareId, ArpPacket, EtherType};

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

    if arp.hw_addr_type != ArpHardwareId::ETHERNET || arp.proto_addr_type != EtherType::IPV4 {
        return;
    }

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

    stats.arp();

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

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::{ArpEthIpv4Packet, ArpOperation};

    #[test]
    fn filtered_arp_does_not_increment_stats() {
        let arp = ArpEthIpv4Packet {
            operation: ArpOperation::REQUEST,
            sender_mac: [1, 2, 3, 4, 5, 6],
            sender_ipv4: [10, 0, 0, 1],
            target_mac: [0; 6],
            target_ipv4: [10, 0, 0, 2],
        };
        let bytes = arp.to_bytes();
        let args = Args {
            interface: None,
            host: Some("192.168.1.1".parse().unwrap()),
            port: None,
            hex: false,
            hex_limit: 64,
            max_packets: None,
            no_color: false,
            drop_privileges_to: None,
            protocols: Vec::new(),
            write: None,
            verbose: false,
        };
        let stats = Arc::new(Stats::new());
        handle_arp(&bytes, &args, &stats);
        assert_eq!(stats.arp_count(), 0);
    }
}
