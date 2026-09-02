#![no_main]

use libfuzzer_sys::fuzz_target;
use net_resolver::message::build_query;

// `name` isn't network-controlled the way a response is, but it's still
// this crate's own hand-rolled validation standing between arbitrary
// caller input and the vendored `dns_parser::Builder`, whose
// `write_name` panics outright on a 63-byte label — exactly the class of
// bug a prior review found here (see `message.rs`'s own regression
// tests for the specific 62-vs-63/253-vs-255 off-by-ones). Fuzzing with
// arbitrary (not just valid-UTF8-guaranteed) strings, including ones
// `str::from_utf8` would reject, covers more of that boundary than the
// hand-picked unit tests alone.
fuzz_target!(|name: String| {
    let _ = build_query(&name, 0);
});
