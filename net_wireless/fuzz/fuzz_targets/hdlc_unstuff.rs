#![no_main]

use libfuzzer_sys::fuzz_target;
use net_wireless::hdlc::unstuff;

fuzz_target!(|data: &[u8]| {
    let _ = unstuff(data);
});
