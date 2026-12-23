#![no_main]

use libfuzzer_sys::fuzz_target;
use net_sniffer::cli::Args;
use net_sniffer::context::SniffContext;
use net_sniffer::ethernet::handle_frame;

fuzz_target!(|frame: &[u8]| {
    let args = Args {
        interface: None,
        host: None,
        port: None,
        max_packets: None,
        verbose: false,
        hex: false,
        hex_limit: 512,
        no_color: true,
        write: None,
        drop_privileges_to: None,
        protocols: Vec::new(),
    };
    let ctx = SniffContext::new();

    handle_frame(frame, &args, &ctx);
});
