# net_traceroute

Library-only IPv4/IPv6 traceroute (`cli::Args` defines `clap` arguments for embedding binaries) supporting:

- **ICMPv4 / ICMPv6 Echo** (RFC 792 / RFC 4443) with Paris constant-checksum payload compensation (`--no-paris` disables it).
- **Paris UDP** probes using fixed source and destination ports, with a 2-byte compensating word that gives every probe its own UDP checksum, so a late reply is never credited to a later probe; `Port Unreachable` from the target is reported as `reached_destination: true`.
- **Paris TCP SYN** probes (raw SYN + `IP_HDRINCL` on IPv4 / raw TCP on IPv6 with non-blocking connect fallback on Unix; non-blocking TCP connect + raw ICMP listener on Windows).

## Quick start

```rust,no_run
use net_traceroute::{trace, TraceConfig};
use std::net::{IpAddr, Ipv4Addr};

let target = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
let hops = trace(target, &TraceConfig::default(), |hop| {
    println!("{hop:?}");
})?;
# Ok::<(), net_traceroute::TracerouteError>(())
```

## Privileges and limits

- **Privileges**: Opening raw ICMP/ICMPv6 sockets (and raw TCP sockets on Unix) requires root/`CAP_NET_RAW` on Unix or Administrator elevation on Windows (`TracerouteError::SocketSetup` on failure; no extra SDK needed). On Windows, default firewall rules often drop unsolicited inbound ICMP, making hops appear as `*` timeouts.
- **UDP on Windows**: a Port Unreachable may be reported only on the probe's own UDP socket, without saying which probe caused it. If the destination answers after the timeout, it can then appear one or more hops too far away.
- **TCP on Windows**: probes wait at least 2.5 s whatever the configured timeout, because the OS reports a refused connection only after about 2 s of retries; the RTT of such a hop includes that delay. Silent hops therefore take longer than with the other protocols.
- **TCP via `connect()`** (Windows, and the Unix fallback): the source port stays fixed while probes are answered and changes after an unanswered one, so a late reply is not credited to the next probe. A port set with `--src-port` is kept, giving up that protection.

## Testing

```sh
cargo test -p net_traceroute
```

Unit tests verify Paris ICMPv4/ICMPv6 constant checksums, exact Paris UDPv4/UDPv6 checksum compensation, UDP Port Unreachable destination matching, TCP SYN-ACK/RST and embedded ICMPv4/ICMPv6 parsing (including IPv6 extension headers), late replies and truncated-input safety. If the test process may open raw sockets, it also traces `127.0.0.1` with every protocol; nothing is sent to other hosts. See [fuzz/README.md](fuzz/README.md) for `cargo-fuzz` targets.
