//! A packet sniffer: `capture` pulls frames off a live interface, each
//! module from `ethernet` down to `tcp`/`udp`/`dns`/`http`/`icmp`
//! dissects one layer and hands off to the next, `flow` tracks
//! connections, and `pcap`/`pcapng` optionally write captures to file
//! (`capture::PcapOutput::create` picks the format from `--write`'s
//! extension).
//!
//! `capture::CaptureEngine` (live capture) works out of the box on
//! Linux/macOS/BSD; on Windows it needs the opt-in `npcap` Cargo feature
//! (off by default, so a plain build/test needs neither the Npcap SDK
//! nor runtime — see the README). Every dissection/tracking module is
//! plain, portable Rust that takes frame bytes regardless of source, so
//! it builds, runs, and fuzzes everywhere, even where live capture
//! itself needs more setup.

pub mod arp;
pub mod capture;
pub mod cli;
pub mod colors;
pub mod dhcp;
pub mod dns;
pub mod ethernet;
pub mod flow;
pub mod http;
pub mod icmp;
pub mod icmpv6;
pub mod ipv4;
pub mod ipv6;
pub mod pcap;
pub mod pcapng;
pub mod quic;
pub mod quic_crypto;
pub mod stats;
pub mod tcp;
pub mod tls;
pub mod udp;
pub mod util;

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

use anyhow::Result;

use capture::{CaptureEngine, PcapOutput};
use cli::Args;
use flow::FlowTable;
use quic::QuicConnectionTracker;
use stats::Stats;

/// Runs one capture session with `args` until interrupted (Ctrl+C) or
/// `args.max_packets` is reached, printing status lines and a final
/// summary. This crate ships no CLI binary of its own — build `Args`
/// directly (or via `clap::Parser::parse()`) to drive this from your own.
pub fn run(args: Args) -> Result<()> {
    if args.no_color {
        colors::disable();
    }

    util::print_banner();

    let stats = Arc::new(Stats::new());

    let flows = Arc::new(FlowTable::new());

    let quic_tracker = Arc::new(QuicConnectionTracker::new());

    let pcap: Arc<Mutex<Option<PcapOutput>>> = Arc::new(Mutex::new(
        args.write.as_deref().map(PcapOutput::create).transpose()?,
    ));

    let running = Arc::new(AtomicBool::new(true));
    {
        let running = running.clone();
        match ctrlc::set_handler(move || {
            running.store(false, Ordering::SeqCst);
        }) {
            Ok(()) | Err(ctrlc::Error::MultipleHandlers) => {}
            Err(err) => return Err(err.into()),
        }
    }

    let mut engine = CaptureEngine::new(
        args.clone(),
        stats.clone(),
        flows.clone(),
        quic_tracker,
        pcap,
    )?;

    println!();

    print_startup_info(&args, &engine);

    println!();

    println!("{}", colors::info("Capturing... Press Ctrl+C to stop."));

    println!();

    engine.run(&running)?;

    println!();

    stats.print_summary();

    flows.print_flows();

    Ok(())
}

/// Prints the interface/host-filter/port-filter/protocol-filter/output-path
/// summary [`run`] shows once at the start of a capture session, before
/// any packets are dissected.
fn print_startup_info(args: &Args, engine: &CaptureEngine) {
    println!(
        "{} {}",
        colors::title("Interface:"),
        engine.interface_name(),
    );

    println!(
        "{} {}",
        colors::title("Host Filter:"),
        args.host
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "any".to_string()),
    );

    println!(
        "{} {}",
        colors::title("Port Filter:"),
        args.port
            .map(|p| p.to_string())
            .unwrap_or_else(|| "any".into()),
    );

    println!(
        "{} {}",
        colors::title("Protocols:"),
        if args.protocols.is_empty() {
            "all".into()
        } else {
            args.protocols
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        },
    );

    if let Some(path) = &args.write {
        println!("{} {}", colors::title("Writing pcap:"), path.display());
    }
}
