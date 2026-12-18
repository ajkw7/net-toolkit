#![no_main]

use libfuzzer_sys::fuzz_target;
use net_resolver::message::parse_response;

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        let _ = parse_response(data, 0, "example.com");
        return;
    }
    let id = u16::from_be_bytes([data[0], data[1]]);
    let _ = parse_response(&data[2..], id, "example.com");
    let _ = parse_response(data, 0, "example.com");
});
