# net_sniffer

Protocol dissection (Ethernet, ARP, IPv4/IPv6 with fragment handling,
TCP, UDP, ICMP/ICMPv6, DNS, mDNS, DHCP, HTTP, TLS ClientHello SNI, QUIC
long-header fields), flow tracking, and optional `.pcap` export readable
by Wireshark/tshark/tcpdump.

This crate ships as a library only — no `netsniffer` binary is built
from this repo. `cli::Args` (below) is the `clap` shape an embedding
binary would parse.

Live capture needs a packet-capture backend (`pnet`/libpcap), wired up
by default on `cfg(not(target_os = "windows"))`. On Windows it's behind
the opt-in `npcap` Cargo feature (`cargo build --features npcap`), which
needs the Npcap SDK to link against and the Npcap runtime — installed
with "WinPcap API-compatible Mode" — to actually run. Without that
feature, capture returns an error naming it; unit tests still run on
every platform.

## `Args`

| Flag | Meaning |
| --- | --- |
| `-i, --interface <IF>` | Interface to capture from |
| `--host <IP>` | Only show packets to/from this host |
| `--port <PORT>` | Only show packets using this TCP/UDP port |
| `-p, --protocol <PROTO...>` | Filter to specific protocols (`tcp`, `udp`, `icmp`, `icmpv6`, `arp`, `dns`, `mdns`, `dhcp`, `http`, `tls`, `quic`) |
| `-n, --max-packets <N>` | Stop after N frames |
| `-v, --verbose` | Extra per-protocol detail |
| `-x, --hex` | Hex dump payloads (`--hex-limit` caps bytes shown) |
| `-w, --write <FILE>` | Also write a libpcap-format file |
| `--drop-privileges-to <USER>` | Drop root right after opening the capture socket (Unix; recommended) |
| `--no-color` | Disable ANSI colors |

Capturing generally requires elevated privileges (root, or
`CAP_NET_RAW`/`CAP_NET_ADMIN` on Linux) to open a raw socket —
`--drop-privileges-to` sheds that privilege for the rest of the run.
Ctrl+C stops capture cleanly: the summary, flow table, and (if `-w` was
given) the pcap file are all flushed before exit.

## Testing

```sh
cargo test -p net_sniffer
```

See `fuzz/README.md` for the `cargo-fuzz` targets covering the two
untrusted-input boundaries (raw frame dissection, `.pcap` file parsing).
