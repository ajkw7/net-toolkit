#![no_main]

use libfuzzer_sys::fuzz_target;
use net_resolver::http::read_response;
use std::io::Cursor;

// The hand-rolled HTTP/1.1 response reader (RFC 9112) that terminates
// DoH's TLS stream — real bytes from a server this crate doesn't
// control, per the module's own doc comment. Exercises both the
// `Content-Length` and `Transfer-Encoding: chunked` paths, whichever the
// fuzzer's input happens to declare; `Cursor` gives `&[u8]` the
// `BufRead` this function needs without an actual socket.
fuzz_target!(|data: &[u8]| {
    let mut cursor = Cursor::new(data);
    let _ = read_response(&mut cursor);
});
