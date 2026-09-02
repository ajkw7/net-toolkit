# net_scanner

Active network scanning: ARP sweep (RFC 826), ICMP ping sweep (RFC
792), and TCP connect-scan (RFC 9293) for LAN host/service discovery —
the active counterpart to `net_sniffer`'s passive capture.

This crate ships as a library only — no `net_scanner` binary is built
from this repo. `cli::Args` is the `clap` shape an embedding binary
would parse.

## Quick start

```rust,no_run
use net_scanner::tcp;
use std::net::Ipv4Addr;
use std::time::Duration;

let results = tcp::scan(Ipv4Addr::new(192, 168, 1, 1), [22, 80, 443], Duration::from_millis(500));
for result in results {
    println!("{result:?}");
}
```

- [`tcp`] — connect-scan via the OS's own `connect()`. No elevated
  privileges, works identically everywhere.
- [`icmp`] — ping sweep on a raw ICMP socket. Needs root/`CAP_NET_RAW`
  (Unix) or an elevated/Administrator process (Windows) — same
  privilege story as `net_traceroute`, no extra driver/SDK.
- [`arp`] — ARP sweep on a raw layer-2 capture channel. Needs the same
  `pnet`/capture backend as `net_sniffer`'s live capture, including the
  same opt-in `npcap` Cargo feature on Windows (`cargo build --features
  npcap`, which needs the Npcap SDK to link against and the Npcap
  runtime to run — see `net_sniffer/README.md`). Without it, `arp::scan`
  returns an error naming the feature instead of failing to build.

ARP is generally the most reliable of the three on a LAN: many hosts
firewall ping (breaking `icmp`) or close every port (breaking `tcp`),
but can't firewall ARP without losing IP connectivity entirely.

## Known gaps

- **TCP connect-scan only, no SYN "stealth" scan.** A connect-scan
  completes a full handshake, which is more visible to the target than
  a bare SYN — real scanners offer both. Building/parsing a raw SYN
  probe would need the same raw-socket privilege as `icmp`; not
  implemented here.
- **IPv4 only**, matching `net_traceroute`.

## Testing

```sh
cargo test -p net_scanner
cargo build -p net_scanner --features npcap   # type-checks the ARP path; see the npcap note above for why it doesn't link here without the SDK
```

`tcp`'s tests run a real scan against a loopback listener — not just
wire-format coverage. `arp`/`icmp` build and parse real RFC 826/792 byte
layouts (round-trip and malformed-input coverage); actually sending
probes needs the privileges above and a real network, so isn't
exercised by `cargo test` itself.
