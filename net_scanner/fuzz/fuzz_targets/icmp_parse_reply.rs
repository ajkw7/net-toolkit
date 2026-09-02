#![no_main]

use libfuzzer_sys::fuzz_target;
use net_scanner::icmp::fuzz_parse_reply;

// A raw socket read (IP header + ICMP message) — every byte here is
// whatever a remote host sent back, not something this crate built.
// `expected_id` is fixed rather than fuzzer-controlled: it's a trivial
// equality check already covered by unit tests, so fixing it lets the
// fuzzer spend its whole input budget on the interesting part — the
// header/bounds parsing.
fuzz_target!(|raw: &[u8]| {
    let _ = fuzz_parse_reply(raw, 0x1234);
});
