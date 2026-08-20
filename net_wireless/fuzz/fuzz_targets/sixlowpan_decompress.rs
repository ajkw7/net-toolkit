#![no_main]

use libfuzzer_sys::fuzz_target;
use net_wireless::sixlowpan::{AddressContexts, decompress};

fuzz_target!(|data: &[u8]| {
    let _ = decompress(data, None, None, &AddressContexts::new());
});
