#![no_main]

use libfuzzer_sys::fuzz_target;
use net_wireless::lorawan::parse_data_message;

fuzz_target!(|data: &[u8]| {
    if data.len() < 32 {
        return;
    }
    let mut nwk_skey = [0u8; 16];
    let mut app_skey = [0u8; 16];
    nwk_skey.copy_from_slice(&data[0..16]);
    app_skey.copy_from_slice(&data[16..32]);
    let _ = parse_data_message(&data[32..], &nwk_skey, &app_skey, 0);
});
