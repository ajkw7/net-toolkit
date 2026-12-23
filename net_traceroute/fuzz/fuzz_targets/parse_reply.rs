#![no_main]

use libfuzzer_sys::fuzz_target;
use net_traceroute::packet::{
    ProbeKey, parse_reply, parse_reply_v4, parse_reply_v6, parse_tcp_reply_v4, parse_tcp_reply_v6,
};
use std::net::{Ipv4Addr, Ipv6Addr};

fuzz_target!(|data: &[u8]| {
    let target4 = Ipv4Addr::new(8, 8, 8, 8);
    let target6 = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 8);
    let icmp_key = ProbeKey::Icmp {
        id: 0x1234,
        seq: 0x5678,
    };
    let udp_key = ProbeKey::Udp {
        src_port: 40000,
        dst_port: 33434,
        checksum: 0xBEEF,
        payload: [0x4E, 0x54, 0x12, 0x34],
    };
    let tcp_key = ProbeKey::Tcp {
        src_port: 40000,
        dst_port: 80,
        seq: Some(0x1122_3344),
    };

    let _ = parse_reply(data, target4, 0x1234, 0x5678);
    let _ = parse_reply_v4(data, target4, &udp_key);
    let _ = parse_reply_v4(data, target4, &tcp_key);
    let _ = parse_reply_v6(data, target6, target6, &icmp_key);
    let _ = parse_reply_v6(data, target6, target6, &udp_key);
    let _ = parse_reply_v6(data, target6, target6, &tcp_key);
    let _ = parse_tcp_reply_v4(data, target4, 40000, 80, 0x1122_3344);
    let _ = parse_tcp_reply_v6(data, target6, target6, 40000, 80, 0x1122_3344);
});
