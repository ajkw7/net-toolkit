use std::sync::Arc;

use etherparse::{EtherType, Ethernet2HeaderSlice, SingleVlanHeaderSlice};

use crate::{
    arp, cli::Args, flow::FlowTable, ipv4, ipv6, quic::QuicConnectionTracker, stats::Stats,
};

/// Max VLAN tags to unwrap: single-tagged (0x8100) or QinQ double-tagged.
/// Bounded so attacker-controlled bytes can't spin this loop forever.
const MAX_VLAN_TAGS: u8 = 2;

pub fn handle_frame(
    frame: &[u8],
    args: &Args,
    stats: &Arc<Stats>,
    flows: &Arc<FlowTable>,
    quic_tracker: &QuicConnectionTracker,
) {
    let eth = match Ethernet2HeaderSlice::from_slice(frame) {
        Ok(h) => h,
        Err(_) => return,
    };

    let header_len = eth.slice().len();

    if frame.len() < header_len {
        return;
    }

    // Counted here (not in handle_ipv4/handle_ipv6) so non-IP traffic
    // still contributes to the byte total.
    stats.bytes(frame.len() as u64);

    let mut ether_type = eth.ether_type();
    let mut payload = frame
        .get(header_len..)
        .expect("frame.len() >= header_len checked above");

    // Unwrap VLAN tag(s) so a tagged frame's inner ethertype (not the
    // tag's own 0x8100/0x88a8) drives dispatch below.
    for _ in 0..MAX_VLAN_TAGS {
        if !matches!(
            ether_type,
            EtherType::VLAN_TAGGED_FRAME | EtherType::PROVIDER_BRIDGING
        ) {
            break;
        }

        let vlan = match SingleVlanHeaderSlice::from_slice(payload) {
            Ok(vlan) => vlan,
            Err(_) => return, // truncated VLAN tag
        };

        ether_type = vlan.ether_type();
        payload = payload
            .get(vlan.slice().len()..)
            .expect("SingleVlanHeaderSlice::from_slice succeeded, so its slice fits in payload");
    }

    match ether_type {
        EtherType::IPV4 => {
            ipv4::handle_ipv4(payload, args, stats, flows, quic_tracker);
        }

        EtherType::ARP => {
            arp::handle_arp(payload, args, stats);
        }

        EtherType::IPV6 => {
            ipv6::handle_ipv6(payload, args, stats, flows, quic_tracker);
        }

        _ => {
            if args.verbose {
                println!(
                    "[ETH] type={:?} payload={} bytes",
                    ether_type,
                    payload.len()
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::{PacketBuilder, VlanId};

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

    fn plain_ipv4_udp_frame() -> Vec<u8> {
        let mut buf = Vec::new();
        PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [7, 8, 9, 10, 11, 12])
            .ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
            .udp(1234, 80)
            .write_to_vec(&mut buf, b"hi")
            .unwrap();
        buf
    }

    fn single_vlan_ipv4_udp_frame() -> Vec<u8> {
        let mut buf = Vec::new();
        PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [7, 8, 9, 10, 11, 12])
            .single_vlan(VlanId::try_new(42).unwrap())
            .ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
            .udp(1234, 80)
            .write_to_vec(&mut buf, b"hi")
            .unwrap();
        buf
    }

    fn double_vlan_ipv4_udp_frame() -> Vec<u8> {
        let mut buf = Vec::new();
        PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [7, 8, 9, 10, 11, 12])
            .double_vlan(VlanId::try_new(100).unwrap(), VlanId::try_new(42).unwrap())
            .ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
            .udp(1234, 80)
            .write_to_vec(&mut buf, b"hi")
            .unwrap();
        buf
    }

    #[test]
    fn plain_ipv4_frame_reaches_ipv4_dispatch() {
        let stats = Arc::new(Stats::new());
        let flows = Arc::new(FlowTable::new());
        let quic_tracker = QuicConnectionTracker::new();
        let args = test_args();

        handle_frame(
            &plain_ipv4_udp_frame(),
            &args,
            &stats,
            &flows,
            &quic_tracker,
        );

        assert_eq!(stats.ipv4_count(), 1);
    }

    #[test]
    fn single_vlan_tagged_ipv4_frame_still_reaches_ipv4_dispatch() {
        let stats = Arc::new(Stats::new());
        let flows = Arc::new(FlowTable::new());
        let quic_tracker = QuicConnectionTracker::new();
        let args = test_args();

        handle_frame(
            &single_vlan_ipv4_udp_frame(),
            &args,
            &stats,
            &flows,
            &quic_tracker,
        );

        assert_eq!(stats.ipv4_count(), 1);
    }

    #[test]
    fn double_vlan_tagged_ipv4_frame_still_reaches_ipv4_dispatch() {
        let stats = Arc::new(Stats::new());
        let flows = Arc::new(FlowTable::new());
        let quic_tracker = QuicConnectionTracker::new();
        let args = test_args();

        handle_frame(
            &double_vlan_ipv4_udp_frame(),
            &args,
            &stats,
            &flows,
            &quic_tracker,
        );

        assert_eq!(stats.ipv4_count(), 1);
    }

    #[test]
    fn truncated_vlan_tag_is_dropped_without_panicking() {
        let mut frame = single_vlan_ipv4_udp_frame();
        frame.truncate(14 + 2); // 14-byte Ethernet2 header + partial VLAN tag

        let stats = Arc::new(Stats::new());
        let flows = Arc::new(FlowTable::new());
        let quic_tracker = QuicConnectionTracker::new();
        let args = test_args();

        handle_frame(&frame, &args, &stats, &flows, &quic_tracker);

        assert_eq!(stats.ipv4_count(), 0);
    }
}
