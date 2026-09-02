#![no_main]

use libfuzzer_sys::fuzz_target;
use net_scanner::arp::fuzz_parse_reply;

// A raw Ethernet frame off the capture channel — every byte here is
// whatever showed up on the LAN segment, not something this crate built.
fuzz_target!(|frame: &[u8]| {
    let _ = fuzz_parse_reply(frame);
});
