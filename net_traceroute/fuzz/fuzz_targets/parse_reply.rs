#![no_main]

use libfuzzer_sys::fuzz_target;
use net_traceroute::packet::parse_reply;

// Every byte here is a raw IPv4 packet as read back off the traceroute
// socket (see `socket::IcmpSocket::recv_reply`) — an on-path attacker,
// or just a noisy/misbehaving router, controls all of it. `expected_id`/
// `expected_seq` are fixed rather than fuzzer-controlled: the id/seq
// match itself is a trivial equality check already covered by unit
// tests, and fixing them lets the fuzzer spend its whole input budget
// on the interesting part — the embedded-packet bounds/offset parsing.
use std::net::Ipv4Addr;

fuzz_target!(|data: &[u8]| {
    let _ = parse_reply(data, Ipv4Addr::new(8, 8, 8, 8), 0x1234, 0x5678);
});
