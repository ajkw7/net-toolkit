#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    net_file_transfer::rns::resource::fuzz_parse_resource_adv(data);
});
