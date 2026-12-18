#![no_main]

use dns_parser::Packet;
use libfuzzer_sys::fuzz_target;
use net_mdns::record::{fuzz_merge_records_for_service, fuzz_merge_records_into};
use std::collections::HashMap;

// `Packet::parse` is `dns_parser`'s own wire-format decode (an already
// widely-used external dependency); what this crate wrote itself, and
// what previously had a real RFC 6762 §10.1 goodbye-handling bug, is
// `merge_records_into`'s own record-walking logic downstream of that
// parse. Feeding it real (if arbitrary) parsed records, across repeated
// calls that accumulate into the same maps the way a real multi-packet
// mDNS session does, covers that logic directly.
fuzz_target!(|data: &[u8]| {
    let Ok(packet) = Packet::parse(data) else {
        return;
    };
    let mut instances = HashMap::new();
    let mut instance_ttls = HashMap::new();
    fuzz_merge_records_into(&mut instances, &mut instance_ttls, &packet);
    // A second pass over the same packet exercises the "already tracked"
    // paths (goodbye-removes-a-known-address, TTL overwrite, ...) that a
    // single pass from an empty map can't reach.
    fuzz_merge_records_into(&mut instances, &mut instance_ttls, &packet);

    let mut filtered = HashMap::new();
    let mut filtered_ttls = HashMap::new();
    fuzz_merge_records_for_service(&mut filtered, &mut filtered_ttls, &packet, "_http._tcp.local");
    fuzz_merge_records_for_service(&mut filtered, &mut filtered_ttls, &packet, "_http._tcp.local");
});
