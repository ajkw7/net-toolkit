# net_traceroute

Library-only IPv4 ICMP Echo traceroute (RFC 792; `cli::Args` defines `clap` arguments for embedding binaries). Sends ICMP Echo Requests with incrementing TTL on a raw socket and reports each hop's Time Exceeded or final Echo Reply.

## Quick Start

```rust,no_run
use net_traceroute::{trace, TraceConfig};
use std::net::Ipv4Addr;

let hops = trace(Ipv4Addr::new(8, 8, 8, 8), &TraceConfig::default(), |hop| {
    println!("{hop:?}");
})?;
# Ok::<(), net_traceroute::TracerouteError>(())
```

## Privileges and Limits

- **Privileges**: Opening a raw ICMP socket requires root/`CAP_NET_RAW` on Unix or Administrator elevation on Windows (`TracerouteError::SocketSetup` on failure; no extra SDK needed). On Windows, default firewall rules often drop unsolicited inbound ICMP, making hops appear as `*` timeouts.
- **Limits**: IPv4 only (no IPv6/ICMPv6 RFC 4443) and ICMP Echo probes only (no UDP/TCP probe modes).

## Testing

```sh
cargo test -p net_traceroute
```

Unit tests verify RFC 792 packet encoding/decoding (including embedded original packets in Time Exceeded) offline without sending live probes. See [fuzz/README.md](fuzz/README.md) for `cargo-fuzz` targets.
