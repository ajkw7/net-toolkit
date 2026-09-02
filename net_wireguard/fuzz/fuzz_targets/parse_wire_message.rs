#![no_main]

use libfuzzer_sys::fuzz_target;
use net_wireguard::message;

// Mirrors `Device::handle_udp_packet`'s own dispatch (device.rs) on the
// message type byte: every byte here is exactly what a real UDP `recv`
// off the wire hands that function, before any decryption or MAC check
// — an attacker who can reach the listening port controls all of it.
fuzz_target!(|data: &[u8]| {
    match data.first().copied() {
        Some(1) => {
            let _ = message::parse_handshake_init(data);
        }
        Some(2) => {
            let _ = message::parse_handshake_response(data);
        }
        Some(3) => {
            let _ = message::parse_cookie_reply(data);
        }
        Some(4) => {
            let _ = message::parse_transport_header(data);
        }
        _ => {}
    }
});
