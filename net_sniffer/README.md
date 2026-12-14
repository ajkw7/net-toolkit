# net_sniffer

Library-only packet dissector (Ethernet, ARP, IPv4/IPv6 with fragmentation, TCP, UDP, ICMP/ICMPv6, DNS, mDNS, DHCP, HTTP, TLS ClientHello SNI, QUIC long headers), flow tracker, and `.pcap` exporter (`cli::Args` defines `clap` arguments for embedding binaries).

Live capture uses `pnet`/libpcap (default on non-Windows; on Windows requires `--features npcap`, Npcap SDK to build, and Npcap runtime in WinPcap-compatible mode). Without `npcap` on Windows, live capture returns an error naming the feature; unit tests run everywhere. Ctrl+C flushes the summary, flow table, and `.pcap` file.

## Flags

| Flag | Meaning |
| --- | --- |
| `-i, --interface <IF>` | Network interface to capture |
| `--host <IP>` / `--port <PORT>` | Filter by host IP or TCP/UDP port |
| `-p, --protocol <PROTO...>` | Filter protocols (`tcp`, `udp`, `icmp`, `icmpv6`, `arp`, `dns`, `mdns`, `dhcp`, `http`, `tls`, `quic`) |
| `-n, --max-packets <N>` | Stop after `N` frames |
| `-v, --verbose` | Extra per-protocol detail |
| `-x, --hex` | Hex-dump payloads (`--hex-limit` caps bytes) |
| `-w, --write <FILE>` | Write libpcap-format output |
| `--drop-privileges-to <USER>` | Drop root/`CAP_NET_RAW`/`CAP_NET_ADMIN` after opening capture socket (Unix) |
| `--no-color` | Disable ANSI colors |

## Testing

```sh
cargo test -p net_sniffer
```

See [fuzz/README.md](fuzz/README.md) for `cargo-fuzz` targets on frame dissection and `.pcap`/`.pcapng` parsing.
