//! Exercises `net_ssh_guard_ebpf_common::filter_packet` directly on hand-made
//! IPv4, IPv6, VLAN, fragment, and extension-header packets across every
//! platform. No eBPF program is loaded into the kernel, so this verifies the
//! packet-filter logic rather than the Linux kernel verifier.

use net_ssh_guard_ebpf_common::{
    AttemptInfo, GuardConfig, IpKey, MAX_IPV6_EXT_HEADERS, MAX_MONITORED_PORTS, MapOps,
    PacketReader, XDP_DROP, XDP_PASS, filter_packet,
};
use std::collections::HashMap;

struct SlicePacket<'a>(&'a [u8]);

impl PacketReader for SlicePacket<'_> {
    fn read_u8(&self, offset: usize) -> Option<u8> {
        self.0.get(offset).copied()
    }

    fn read_be16(&self, offset: usize) -> Option<u16> {
        let slice = self.0.get(offset..offset.checked_add(2)?)?;
        Some(u16::from_be_bytes(slice.try_into().ok()?))
    }

    fn read_bytes<const N: usize>(&self, offset: usize) -> Option<[u8; N]> {
        self.0.get(offset..offset.checked_add(N)?)?.try_into().ok()
    }
}

struct StubMaps {
    config: Option<GuardConfig>,
    banned: HashMap<IpKey, u8>,
    attempts: HashMap<IpKey, AttemptInfo>,
    now_ns: u64,
}

impl StubMaps {
    fn new() -> Self {
        Self {
            config: None,
            banned: HashMap::new(),
            attempts: HashMap::new(),
            now_ns: 1000,
        }
    }

    fn configure(&mut self, ipv6_prefix: u8, port: u16) {
        let mut ports = [0u16; MAX_MONITORED_PORTS];
        ports[0] = port;
        self.config = Some(GuardConfig {
            window_ns: 100,
            ports,
            port_count: 1,
            ipv6_prefix,
            reserved: [0u8; 6],
        });
    }

    fn ban(&mut self, addr: [u8; 16], prefix: u8) {
        self.banned.insert(IpKey { addr }, prefix);
    }

    fn count(&self, addr: [u8; 16]) -> u64 {
        self.attempts
            .get(&IpKey { addr })
            .map_or(0, |info| info.count)
    }

    fn run(&mut self, pkt: &[u8]) -> u32 {
        filter_packet(&SlicePacket(pkt), self)
    }
}

impl MapOps for StubMaps {
    fn config(&self) -> Option<GuardConfig> {
        self.config
    }

    fn is_banned(&self, key: &IpKey, prefix: u8) -> bool {
        self.banned.get(key).is_some_and(|&p| p == prefix)
    }

    fn now_ns(&self) -> u64 {
        self.now_ns
    }

    fn record_syn(&mut self, key: &IpKey, now_ns: u64, window_ns: u64) {
        if let Some(existing) = self.attempts.get_mut(key)
            && now_ns >= existing.last_seen_ns
            && now_ns.saturating_sub(existing.last_seen_ns) <= window_ns
        {
            existing.count = existing.count.wrapping_add(1);
            return;
        }
        self.attempts.insert(
            *key,
            AttemptInfo {
                count: 1,
                last_seen_ns: now_ns,
            },
        );
    }
}

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const EXT_HOP_BY_HOP: u8 = 0;
const EXT_ROUTING: u8 = 43;
const EXT_FRAGMENT: u8 = 44;
const EXT_AUTH: u8 = 51;
const EXT_DEST_OPTIONS: u8 = 60;
const SYN: u8 = 0x02;
const ACK: u8 = 0x10;

// 2001:db8:1:a:a:b:c:d, 2001:db8:1:a:a:b:c:e, and their /64 and /61.
const HOST: [u8; 16] = [
    0x20, 1, 0xd, 0xb8, 0, 1, 0, 0xa, 0, 0xa, 0, 0xb, 0, 0xc, 0, 0xd,
];
const NEIGHBOUR: [u8; 16] = [
    0x20, 1, 0xd, 0xb8, 0, 1, 0, 0xa, 0, 0xa, 0, 0xb, 0, 0xc, 0, 0xe,
];
const NET64: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 1, 0, 0xa, 0, 0, 0, 0, 0, 0, 0, 0];
const NET61: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 1, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0];
const MAPPED: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1];

fn push_ethernet(buf: &mut Vec<u8>, proto: u16) {
    buf.clear();
    buf.extend_from_slice(&[0u8; 12]);
    buf.extend_from_slice(&proto.to_be_bytes());
}

fn push_ipv6(buf: &mut Vec<u8>, source: [u8; 16], next: u8) {
    let mut header = [0u8; 40];
    header[0] = 0x60;
    header[6] = next;
    header[7] = 64;
    header[8..24].copy_from_slice(&source);
    header[39] = 1;
    buf.extend_from_slice(&header);
}

fn push_ext(buf: &mut Vec<u8>, next: u8, hdrlen: u8, len: usize) {
    let mut header = vec![0xeeu8; len];
    if let Some(slot) = header.get_mut(0) {
        *slot = next;
    }
    if let Some(slot) = header.get_mut(1) {
        *slot = hdrlen;
    }
    if len > 2
        && let Some(slice) = header.get_mut(2..len.min(8))
    {
        slice.fill(0);
    }
    buf.extend_from_slice(&header);
}

fn push_fragment(buf: &mut Vec<u8>, next: u8, offset: u16, more: u16) {
    let field = (offset << 3) | more;
    let mut header = [0u8; 8];
    header[0] = next;
    header[2..4].copy_from_slice(&field.to_be_bytes());
    buf.extend_from_slice(&header);
}

fn push_tcp(buf: &mut Vec<u8>, port: u16, flags: u8) {
    let mut header = [0u8; 20];
    header[0] = 0x30;
    header[1] = 0x39;
    header[2..4].copy_from_slice(&port.to_be_bytes());
    header[12] = 0x50;
    header[13] = flags;
    buf.extend_from_slice(&header);
}

fn simple_syn(source: [u8; 16]) -> Vec<u8> {
    let mut pkt = Vec::new();
    push_ethernet(&mut pkt, 0x86DD);
    push_ipv6(&mut pkt, source, IPPROTO_TCP);
    push_tcp(&mut pkt, 22, SYN);
    pkt
}

#[test]
fn ipv4_counting_truncation_bans_fragments_and_options() {
    let mut maps = StubMaps::new();
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[9] = IPPROTO_TCP;
    ip[12..16].copy_from_slice(&[192, 0, 2, 1]);

    let mut pkt = Vec::new();
    push_ethernet(&mut pkt, 0x0800);
    pkt.extend_from_slice(&ip);
    push_tcp(&mut pkt, 22, SYN);

    assert_eq!(maps.run(&pkt), XDP_PASS);
    assert_eq!(maps.run(&pkt), XDP_PASS);
    assert_eq!(maps.count(MAPPED), 2);

    for len in 0..pkt.len() {
        let truncated = pkt.get(..len).expect("len < pkt.len()");
        assert_eq!(maps.run(truncated), XDP_PASS);
    }
    assert_eq!(maps.count(MAPPED), 2);

    maps.ban(MAPPED, 128);
    assert_eq!(maps.run(&pkt), XDP_DROP);

    // A later fragment has no TCP header.
    *pkt.get_mut(14 + 7).expect("ipv4 frag offset byte") = 1;
    assert_eq!(maps.run(&pkt), XDP_PASS);

    // Options move the TCP header.
    let mut maps = StubMaps::new();
    ip[0] = 0x46;
    push_ethernet(&mut pkt, 0x0800);
    pkt.extend_from_slice(&ip);
    pkt.extend_from_slice(&[1, 1, 1, 1]);
    push_tcp(&mut pkt, 22, SYN);
    maps.run(&pkt);
    assert_eq!(maps.count(MAPPED), 1);
}

#[test]
fn ipv6_counting_ports_windows_and_ipv4_mapped_rejection() {
    let mut maps = StubMaps::new();
    assert_eq!(maps.run(&simple_syn(HOST)), XDP_PASS);
    assert_eq!(maps.run(&simple_syn(NEIGHBOUR)), XDP_PASS);
    assert_eq!(maps.count(NET64), 2);
    assert_eq!(maps.count(HOST), 0);

    // Only an initial SYN to a monitored port counts.
    let mut pkt = Vec::new();
    push_ethernet(&mut pkt, 0x86DD);
    push_ipv6(&mut pkt, HOST, IPPROTO_TCP);
    push_tcp(&mut pkt, 22, SYN | ACK);
    maps.run(&pkt);

    push_ethernet(&mut pkt, 0x86DD);
    push_ipv6(&mut pkt, HOST, IPPROTO_TCP);
    push_tcp(&mut pkt, 23, SYN);
    maps.run(&pkt);

    push_ethernet(&mut pkt, 0x86DD);
    push_ipv6(&mut pkt, HOST, IPPROTO_UDP);
    push_tcp(&mut pkt, 22, SYN);
    maps.run(&pkt);
    assert_eq!(maps.count(NET64), 2);

    let mut maps = StubMaps::new();
    maps.configure(61, 2222);
    push_ethernet(&mut pkt, 0x86DD);
    push_ipv6(&mut pkt, HOST, IPPROTO_TCP);
    push_tcp(&mut pkt, 2222, SYN);
    maps.run(&pkt);
    assert_eq!(maps.count(NET61), 1);
    maps.now_ns += 101; // past the window
    maps.run(&pkt);
    assert_eq!(maps.count(NET61), 1);
    maps.run(&pkt);
    assert_eq!(maps.count(NET61), 2);

    let mut maps = StubMaps::new();
    maps.configure(128, 22);
    maps.run(&simple_syn(HOST));
    assert_eq!(maps.count(HOST), 1);

    // Must not count against the IPv4 address.
    let mut maps = StubMaps::new();
    maps.configure(128, 22);
    maps.ban(MAPPED, 128);
    assert_eq!(maps.run(&simple_syn(MAPPED)), XDP_PASS);
    assert_eq!(maps.count(MAPPED), 0);
}

#[test]
fn ipv6_bans_network_vs_host_and_base_address() {
    let mut maps = StubMaps::new();
    maps.ban(NET64, 64);
    assert_eq!(maps.run(&simple_syn(HOST)), XDP_DROP);
    let mut ack_pkt = Vec::new();
    push_ethernet(&mut ack_pkt, 0x86DD);
    push_ipv6(&mut ack_pkt, HOST, IPPROTO_TCP);
    push_tcp(&mut ack_pkt, 22, ACK);
    assert_eq!(maps.run(&ack_pkt), XDP_DROP);

    let mut maps = StubMaps::new();
    maps.ban(HOST, 128);
    assert_eq!(maps.run(&simple_syn(HOST)), XDP_DROP);
    assert_eq!(maps.run(&simple_syn(NEIGHBOUR)), XDP_PASS);

    // A ban of a network's base address alone is not one of the network.
    let mut maps = StubMaps::new();
    maps.ban(NET64, 128);
    assert_eq!(maps.run(&simple_syn(HOST)), XDP_PASS);
    assert_eq!(maps.run(&simple_syn(NET64)), XDP_DROP);
}

#[test]
fn ipv6_extension_headers_vlan_truncation_and_limits() {
    // Every kind, with lengths that tell the units apart, behind a VLAN tag.
    let mut maps = StubMaps::new();
    let mut pkt = Vec::new();
    push_ethernet(&mut pkt, 0x8100);
    pkt.extend_from_slice(&[0, 7, 0x86, 0xdd]);
    push_ipv6(&mut pkt, HOST, EXT_HOP_BY_HOP);
    push_ext(&mut pkt, EXT_DEST_OPTIONS, 0, 8);
    push_ext(&mut pkt, EXT_ROUTING, 2, 24);
    push_ext(&mut pkt, EXT_FRAGMENT, 1, 16);
    push_fragment(&mut pkt, EXT_AUTH, 0, 1);
    push_ext(&mut pkt, EXT_DEST_OPTIONS, 4, 24);
    push_ext(&mut pkt, IPPROTO_TCP, 0, 8);
    push_tcp(&mut pkt, 22, SYN);

    assert_eq!(maps.run(&pkt), XDP_PASS);
    assert_eq!(maps.count(NET64), 1);

    // Cut off anywhere, it is passed without being counted or misread.
    for len in 0..pkt.len() {
        let truncated = pkt.get(..len).expect("len < pkt.len()");
        assert_eq!(maps.run(truncated), XDP_PASS);
    }
    assert_eq!(maps.count(NET64), 1);

    // The longest header there can be.
    let mut maps = StubMaps::new();
    push_ethernet(&mut pkt, 0x86DD);
    push_ipv6(&mut pkt, HOST, EXT_DEST_OPTIONS);
    push_ext(&mut pkt, IPPROTO_TCP, 255, 2048);
    push_tcp(&mut pkt, 22, SYN);
    maps.run(&pkt);
    assert_eq!(maps.count(NET64), 1);

    // Lengths that point past the end of the packet.
    for len in (14 + 40)..pkt.len() {
        let truncated = pkt.get(..len).expect("len < pkt.len()");
        assert_eq!(maps.run(truncated), XDP_PASS);
    }
    assert_eq!(maps.count(NET64), 1);

    // A later fragment has no TCP header, whatever its bytes look like.
    let mut maps = StubMaps::new();
    push_ethernet(&mut pkt, 0x86DD);
    push_ipv6(&mut pkt, HOST, EXT_FRAGMENT);
    push_fragment(&mut pkt, IPPROTO_TCP, 1, 0);
    push_tcp(&mut pkt, 22, SYN);
    assert_eq!(maps.run(&pkt), XDP_PASS);
    assert_eq!(maps.count(NET64), 0);

    // One header more than is examined.
    let mut maps = StubMaps::new();
    push_ethernet(&mut pkt, 0x86DD);
    push_ipv6(&mut pkt, HOST, EXT_DEST_OPTIONS);
    for _ in 0..MAX_IPV6_EXT_HEADERS {
        push_ext(&mut pkt, EXT_DEST_OPTIONS, 0, 8);
    }
    push_ext(&mut pkt, IPPROTO_TCP, 0, 8);
    push_tcp(&mut pkt, 22, SYN);
    assert_eq!(maps.run(&pkt), XDP_PASS);
    assert_eq!(maps.count(NET64), 0);

    // No next header (59).
    push_ethernet(&mut pkt, 0x86DD);
    push_ipv6(&mut pkt, HOST, 59);
    push_tcp(&mut pkt, 22, SYN);
    assert_eq!(maps.run(&pkt), XDP_PASS);
    assert_eq!(maps.count(NET64), 0);
}
