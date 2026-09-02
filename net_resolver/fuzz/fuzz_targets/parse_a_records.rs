#![no_main]

use libfuzzer_sys::fuzz_target;
use net_resolver::message::parse_a_records;

// The DNS message body a DoH/DoT server hands back — real bytes from a
// server this crate doesn't control, per `http.rs`'s own doc comment.
// `dns_parser` does the underlying wire-format decode, but this
// function's own record-walking/filtering logic is this crate's, and is
// what a prior review found off-by-one bugs in (see `message.rs`'s
// `build_query` regression tests for the sibling bug this target's
// counterpart, `build_query`, now guards).
fuzz_target!(|data: &[u8]| {
    let _ = parse_a_records(data);
});
