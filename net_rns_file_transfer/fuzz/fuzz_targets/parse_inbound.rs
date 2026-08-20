#![no_main]

use libfuzzer_sys::fuzz_target;
use net_file_transfer::protocol::Inbound;

fuzz_target!(|data: &[u8]| {
    if let Ok(line) = std::str::from_utf8(data) {
        let _ = serde_json::from_str::<Inbound>(line);
    }
});
