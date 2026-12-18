# net_scanner

Library-only active IPv4 LAN scanner (`cli::Args` defines `clap` arguments for embedding binaries): ARP sweep (RFC 826), ICMP ping sweep (RFC 792), and TCP connect-scan (RFC 9293).

## Quick Start

```rust,no_run
use net_scanner::tcp;
use std::net::Ipv4Addr;
use std::time::Duration;

let results = tcp::scan(Ipv4Addr::new(192, 168, 1, 1), [22, 80, 443], Duration::from_millis(500));
for result in results {
    println!("{result:?}");
}
```

## Scan Modes and Limits

- **`tcp`**: OS `connect()` scan; unprivileged on all platforms (completes full handshake; no raw SYN stealth scan).
- **`icmp`**: raw ICMP socket; requires root/`CAP_NET_RAW` (Unix) or Administrator (Windows).
- **`arp`**: layer-2 capture via `pnet`; most reliable on LANs (hosts cannot block ARP without losing IP connectivity). On Windows requires `--features npcap` plus the Npcap SDK and runtime (returns an error naming `npcap` otherwise).
- **Limit**: IPv4 only.

## Testing

```sh
cargo test -p net_scanner
cargo build -p net_scanner --features npcap   # type-checks ARP path (linking needs Npcap SDK)
```

`tcp` tests run against a real loopback listener; `arp`/`icmp` test RFC 826/792 packet round-trips and malformed inputs offline. See [fuzz/README.md](fuzz/README.md) for `cargo-fuzz` targets.
