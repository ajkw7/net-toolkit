//! Command-line front end for the `net_ssh_guard` library.
//!
//! Exit status: 0 on success, 1 if the command failed, 2 for invalid
//! arguments.

use std::io::{self, Write};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use ipnetwork::IpNetwork;
use net_ssh_guard::firewall::LiveRange;

/// Bans hosts that keep failing to log in over SSH.
#[derive(Parser)]
#[command(name = "net_ssh_guard", version)]
struct Cli {
    /// Configuration file
    #[arg(
        short,
        long,
        global = true,
        value_name = "FILE",
        default_value = "config.toml"
    )]
    config: String,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Watch the log and ban offenders until interrupted
    Run {
        /// Only log what would be banned, without banning it
        #[arg(long)]
        dry_run: bool,
    },
    /// Print the bans that are in nftables now
    List,
    /// Lift every ban inside an address or network
    Unban {
        /// Address or network, e.g. 203.0.113.5 or 2001:db8::/64
        target: IpNetwork,
    },
}

fn main() -> ExitCode {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    match execute(&Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn execute(cli: &Cli) -> anyhow::Result<()> {
    match &cli.command {
        Command::Run { dry_run } => net_ssh_guard::start(&cli.config, *dry_run),
        Command::List => {
            let bans = net_ssh_guard::list(&cli.config)?;
            print_lines(bans.iter().map(describe))
        }
        Command::Unban { target } => {
            let lifted = net_ssh_guard::unban(&cli.config, &target.to_string())?;
            if lifted.is_empty() {
                eprintln!("{target} was not banned");
            }
            print_lines(lifted.iter().map(|ban| format!("unbanned {ban}")))
        }
    }
}

fn describe(ban: &LiveRange) -> String {
    match ban.expires_in() {
        Some(left) => format!("{ban}\texpires in {}s", left.as_secs()),
        None => format!("{ban}\tdoes not expire"),
    }
}

/// Prints to stdout; a reader that stops early (e.g. `head`) is no error.
fn print_lines(lines: impl Iterator<Item = String>) -> anyhow::Result<()> {
    let mut stdout = io::stdout().lock();
    for line in lines {
        match writeln!(stdout, "{line}") {
            Err(err) if err.kind() == io::ErrorKind::BrokenPipe => break,
            result => result?,
        }
    }
    Ok(())
}
