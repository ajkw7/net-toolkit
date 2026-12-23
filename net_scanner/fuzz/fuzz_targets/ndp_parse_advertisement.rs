#![no_main]

use libfuzzer_sys::fuzz_target;
use net_scanner::ndp::fuzz_parse_advertisement;

fuzz_target!(|frame: &[u8]| {
    let _ = fuzz_parse_advertisement(frame);
});
