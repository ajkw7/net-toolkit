//! Command-line front end for the `net_scanner` library.
//!
//! Exit status: 0 if the scan ran (whether or not anything answered), 1 if
//! it failed, 2 for invalid arguments.

use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::process::ExitCode;
use std::time::Duration;

use clap::{CommandFactory, Parser, error::ErrorKind};
use ipnetwork::{IpNetwork, Ipv4Network, Ipv6Network};
use net_scanner::{
    ScanError, arp,
    cli::{Args, Command},
    icmp, ndp, tcp,
};

fn main() -> ExitCode {
    let args = Args::parse();
    if let Command::Port { ports, .. } = &args.command
        && ports.is_empty()
    {
        let mut command = Args::command();
        let error = command.error(ErrorKind::MissingRequiredArgument, "no ports to scan given");
        let _ = error.print();
        return ExitCode::from(2);
    }

    let report = match scan(args.command) {
        Ok(report) => report,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };
    match io::stdout().lock().write_all(report.as_bytes()) {
        // The reader (e.g. `head`) has seen enough.
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: writing the results failed: {err}");
            ExitCode::FAILURE
        }
        Ok(()) => ExitCode::SUCCESS,
    }
}

/// Runs one scan and returns its results as text.
fn scan(command: Command) -> Result<String, ScanError> {
    let mut lines = Vec::new();
    match command {
        Command::Arp {
            cidr,
            interface,
            timeout_ms,
        } => {
            let timeout = Duration::from_millis(timeout_ms);
            let found = arp::scan(hosts(cidr), interface.as_deref(), timeout)?;
            for host in &found {
                let mac = host.mac.map(|byte| format!("{byte:02x}")).join(":");
                lines.push(format!("{}\t{mac}", host.ip));
            }
            lines.push(format!("{} host(s) answered", found.len()));
        }
        Command::Ndp {
            cidr,
            interface,
            timeout_ms,
        } => {
            check_v6_prefix(cidr)?;
            let timeout = Duration::from_millis(timeout_ms);
            let found = ndp::scan(cidr.iter(), interface.as_deref(), timeout)?;
            for host in &found {
                let mac = host.mac.map(|byte| format!("{byte:02x}")).join(":");
                lines.push(format!("{}\t{mac}", host.ip));
            }
            lines.push(format!("{} host(s) answered", found.len()));
        }
        Command::Ping { cidr, timeout_ms } => {
            let timeout = Duration::from_millis(timeout_ms);
            let probed = match cidr {
                IpNetwork::V4(v4) => icmp::scan(hosts(v4).map(IpAddr::V4), timeout)?,
                IpNetwork::V6(v6) => {
                    check_v6_prefix(v6)?;
                    icmp::scan(v6.iter().map(IpAddr::V6), timeout)?
                }
            };
            let mut answered = 0;
            for host in &probed {
                if let Some(rtt) = host.rtt {
                    answered += 1;
                    lines.push(format!("{}\t{rtt:.1?}", host.target));
                }
            }
            lines.push(format!("{answered} of {} host(s) answered", probed.len()));
        }
        Command::Port {
            target,
            ports,
            timeout_ms,
        } => {
            let results = tcp::scan(target, ports, Duration::from_millis(timeout_ms));
            for result in &results {
                let state = if result.open { "open" } else { "not open" };
                lines.push(format!("{}\t{state}", result.port));
            }
        }
    }
    lines.push(String::new());
    Ok(lines.join("\n"))
}

/// Rejects IPv6 prefixes larger than `/112` (65,536 addresses) before
/// iterating.
fn check_v6_prefix(cidr: Ipv6Network) -> Result<(), ScanError> {
    if cidr.prefix() < 112 {
        let host_bits = 128u32.saturating_sub(u32::from(cidr.prefix()));
        let count = if host_bits >= usize::BITS {
            usize::MAX
        } else {
            1usize << host_bits
        };
        return Err(ScanError::TooManyTargets(count));
    }
    Ok(())
}

/// The addresses of `cidr` that can belong to a host: not its network and
/// broadcast address, unless it is a `/31` or `/32`.
fn hosts(cidr: Ipv4Network) -> impl Iterator<Item = Ipv4Addr> {
    cidr.iter()
        .filter(move |&ip| cidr.prefix() >= 31 || (ip != cidr.network() && ip != cidr.broadcast()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_leaves_out_the_network_and_broadcast_addresses() {
        let list = |cidr: &str| hosts(cidr.parse().unwrap()).collect::<Vec<_>>();
        assert_eq!(
            list("127.0.0.5/30"),
            [Ipv4Addr::new(127, 0, 0, 5), Ipv4Addr::new(127, 0, 0, 6)]
        );
        assert_eq!(list("127.0.0.4/31").len(), 2);
        assert_eq!(list("127.0.0.1"), [Ipv4Addr::LOCALHOST]);
    }
}
