//! Command-line front end for the `net_sniffer` library.
//!
//! Exit status: 0 on success, 1 if capturing or reading failed, 2 for
//! invalid arguments.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use net_sniffer::cli::Args;

/// Captures packets from a network interface, or reads them from a capture
/// file, and prints what is in them.
#[derive(Parser)]
#[command(name = "net_sniffer", version)]
struct Cli {
    /// Read packets from this .pcap or .pcapng file instead of an interface
    #[arg(
        short = 'r',
        long,
        value_name = "FILE",
        conflicts_with_all = ["interface", "write", "drop_privileges_to"]
    )]
    read: Option<PathBuf>,

    #[command(flatten)]
    args: Args,
}

fn main() -> ExitCode {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let cli = Cli::parse();
    let result = match &cli.read {
        Some(path) => net_sniffer::run_file(&cli.args, path),
        None => net_sniffer::run(cli.args),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}
