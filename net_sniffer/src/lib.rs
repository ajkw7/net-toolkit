//! A packet sniffer: `capture` pulls frames off a live interface, each
//! module from `ethernet` down to `tcp`/`udp`/`dns`/`http`/`icmp`
//! dissects one layer and hands off to the next, `flow` tracks
//! connections, and `pcap`/`pcapng` optionally write captures to file
//! (`capture::PcapOutput::create` picks the format from `--write`'s
//! extension). [`run`] captures live, [`run_file`] dissects a capture file.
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
pub mod clock;
pub mod colors;
pub mod context;
mod crypto_stream;
pub mod dhcp;
pub mod dns;
pub mod dns_cache;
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
#[cfg(test)]
mod quic_handshake_tests;
pub mod stats;
pub mod tcp;
pub mod tls;
pub mod udp;
pub mod util;

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

use anyhow::{Context, Result};

use capture::{CaptureEngine, PcapOutput};
use cli::Args;
use context::SniffContext;
use pcap::{PcapReader, PcapRecord};
use pcapng::PcapNgReader;

/// Runs one capture session with `args` until interrupted (Ctrl+C) or
/// `args.max_packets` is reached, printing status lines and a final
/// summary. The `net_sniffer` program (Cargo feature `cli`) is a thin
/// wrapper around this and [`run_file`].
pub fn run(args: Args) -> Result<()> {
    if args.no_color {
        colors::disable();
    }

    util::print_banner();

    let ctx = SniffContext::new();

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

    let mut engine = CaptureEngine::new(args.clone(), ctx.clone(), pcap)?;

    println!();

    print_startup_info(&args, &engine);

    println!();

    println!("{}", colors::info("Capturing... Press Ctrl+C to stop."));

    println!();

    engine.run(&running)?;

    println!();

    ctx.stats.print_summary();

    ctx.flows.print_flows();

    Ok(())
}

/// Dissects the frames of a `.pcap` or `.pcapng` file as [`run`] does live
/// ones, then prints the summary. The format is told by the file's first
/// bytes, not its name. Filters and `args.max_packets` apply; what only
/// concerns a live capture (`interface`, `write`, `drop_privileges_to`) is
/// ignored. Times in the summary are of the reading, not of the capture.
///
/// # Errors
/// If the file can't be read, isn't a supported capture file, or is damaged.
/// In the last case, the frames before the damage are still printed and
/// summarized first.
pub fn run_file(args: &Args, path: &Path) -> Result<()> {
    if args.no_color {
        colors::disable();
    }

    let mut frames = CaptureFile::open(path)?;
    let ctx = SniffContext::new();

    util::print_banner();
    println!();
    println!("{} {}", colors::title("Reading:"), path.display());
    println!();

    let limit = args.max_packets.unwrap_or(u64::MAX);
    let mut result = Ok(());
    while ctx.stats.total() < limit {
        match frames.next_record() {
            Ok(Some(record)) => {
                ctx.stats.packet();
                ctx.clock.set_capture_time(record.ts_secs, record.ts_micros);
                ethernet::handle_frame(&record.captured, args, &ctx);
            }
            Ok(None) => break,
            Err(err) => {
                result = Err(err).with_context(|| {
                    format!(
                        "{}: stopped after {} packets",
                        path.display(),
                        ctx.stats.total()
                    )
                });
                break;
            }
        }
    }

    println!();
    ctx.stats.print_summary();
    ctx.flows.print_flows();
    result
}

/// Either capture-file format this crate can read.
enum CaptureFile {
    Classic(PcapReader<BufReader<File>>),
    Ng(PcapNgReader<BufReader<File>>),
}

impl CaptureFile {
    fn open(path: &Path) -> Result<Self> {
        let context = || format!("reading capture file {}", path.display());
        let mut file = BufReader::new(File::open(path).with_context(context)?);
        // The block type every pcapng file starts with, the same in either
        // byte order.
        let is_pcapng = file
            .fill_buf()
            .with_context(context)?
            .starts_with(&[0x0a, 0x0d, 0x0d, 0x0a]);
        if is_pcapng {
            PcapNgReader::from_reader(file).map(Self::Ng)
        } else {
            PcapReader::from_reader(file).map(Self::Classic)
        }
        .with_context(context)
    }

    fn next_record(&mut self) -> Result<Option<PcapRecord>> {
        match self {
            Self::Classic(reader) => reader.next_record(),
            Self::Ng(reader) => reader.next_record(),
        }
    }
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
