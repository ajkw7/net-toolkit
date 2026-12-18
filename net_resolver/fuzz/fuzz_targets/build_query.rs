#![no_main]

use libfuzzer_sys::fuzz_target;
use net_resolver::message::build_query;

// Fuzzes `build_query` over arbitrary UTF-8 strings, verifying that
// whenever `build_query` accepts a domain name, the hand-encoded DNS
// wire packet parses back cleanly with `dns_parser::Packet::parse` and
// contains exactly one question.
fuzz_target!(|name: String| {
    if let Ok(bytes) = build_query(&name, 0) {
        let pkt = dns_parser::Packet::parse(&bytes)
            .expect("valid build_query output must parse back cleanly");
        assert_eq!(pkt.questions.len(), 1);
    }
});
