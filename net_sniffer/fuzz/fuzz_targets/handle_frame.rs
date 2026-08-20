#![no_main]

use libfuzzer_sys::fuzz_target;
use net_sniffer::cli::Args;
use net_sniffer::ethernet::handle_frame;
use net_sniffer::flow::FlowTable;
use net_sniffer::quic::QuicConnectionTracker;
use net_sniffer::stats::Stats;
use std::sync::Arc;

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
    let stats = Arc::new(Stats::new());
    let flows = Arc::new(FlowTable::new());
    let quic_tracker = QuicConnectionTracker::new();

    handle_frame(frame, &args, &stats, &flows, &quic_tracker);
});
