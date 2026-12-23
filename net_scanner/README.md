# net_scanner

Active IPv4/IPv6 LAN scanner, as a library and a command-line program: ARP sweep (RFC 826), NDP sweep (RFC 4861), ICMP/ICMPv6 ping sweep (RFC 792 / RFC 4443), and TCP connect-scan (RFC 9293).

## Quick start

```sh
cargo run -p net_scanner -- port 192.168.1.1 22 80 443
cargo run -p net_scanner -- port ::1 22 80 443
cargo run -p net_scanner -- ping 192.168.1.0/24
cargo run -p net_scanner -- ping fd00::/120
cargo run -p net_scanner -- arp 192.168.1.0/24
cargo run -p net_scanner -- ndp fe80::/120
```

In Rust:

```rust,no_run
use net_scanner::tcp;
use std::net::Ipv4Addr;
use std::time::Duration;

let results = tcp::scan(Ipv4Addr::new(192, 168, 1, 1), [22, 80, 443], Duration::from_millis(500));
for result in results {
    println!("{result:?}");
}
```

## Scan modes and limits

- **`tcp`**: OS `connect()` scan for IPv4 and IPv6 (including scoped link-local `fe80::` targets via `tcp::scan_scoped_v6`); unprivileged on all platforms (completes full handshake; no raw SYN stealth scan).
- **`icmp`**: raw ICMP/ICMPv6 sockets; requires root/`CAP_NET_RAW` (Unix) or Administrator (Windows). Also provides `icmp::discover_v6_link_local` for `ff02::1` multicast discovery. IPv6 CLI sweeps reject prefixes larger than `/112`.
- **`arp`**: layer-2 capture via `pnet` (IPv4); most reliable on LANs (hosts cannot block ARP without losing IP connectivity). On Windows requires `--features npcap` plus the Npcap SDK and runtime (returns an error naming `npcap` otherwise).
- **`ndp`**: layer-2 capture via `pnet` (IPv6 Neighbor Discovery); sends Neighbor Solicitations to `ff02::1:ffXX:XXXX` and validates Neighbor Advertisement `hop_limit == 255` and checksums. Same `npcap` feature requirement on Windows.
- **Interface choice** (`arp`, `ndp`): without `--interface`, the first interface on the targets' network is used. Every interface matches `fe80::` targets, so name one if there are several. On Windows the name has the form `\Device\NPF_{GUID}`; `Get-NetAdapter | Format-List Name, InterfaceGuid` shows the GUID.

## Testing

```sh
cargo test -p net_scanner
cargo build -p net_scanner --features npcap   # type-checks ARP/NDP paths (linking needs Npcap SDK)
```

`tcp` tests run against real IPv4/IPv6 loopback listeners; `arp`/`ndp`/`icmp` test RFC 826/4861/792/4443 packet round-trips and malformed inputs offline. See [fuzz/README.md](fuzz/README.md) for `cargo-fuzz` targets.
