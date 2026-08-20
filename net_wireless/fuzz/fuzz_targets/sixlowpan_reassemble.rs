#![no_main]

use libfuzzer_sys::fuzz_target;
use net_wireless::sixlowpan::Reassembler;

fuzz_target!(|data: &[u8]| {
    let mut reassembler = Reassembler::new();
    let _ = reassembler.feed(data, None, None);
});
