# net_sniffer

Packet dissector (Ethernet, ARP, IPv4/IPv6 with fragmentation, TCP, UDP, ICMP/ICMPv6, DNS with A/AAAA/CNAME/SVCB/HTTPS caching, mDNS, DHCP, HTTP, TLS ClientHello/ServerHello with ECH/ALPN/JA4/JA4S, QUIC v1/v2 with coalesced packets, Initial CRYPTO reassembly, and short-header spin-bit RTT), flow tracker, and `.pcap` exporter, as a library and a command-line program.

## Quick start

The program needs the feature `cli`:

```sh
cargo run -p net_sniffer --features cli -- -i eth0 --protocol dns -w dns.pcap
cargo run -p net_sniffer --features cli -- --read dns.pcap
```

## Live capture

Live capture uses `pnet`/libpcap (default on non-Windows; on Windows requires `--features npcap`, Npcap SDK to build, and Npcap runtime in WinPcap-compatible mode). Without `npcap` on Windows, live capture returns an error naming the feature; unit tests run everywhere. Ctrl+C flushes the summary, flow table, and `.pcap` file.

## Reading capture files

With `--read`, QUIC spin-bit RTTs and the lifetimes of cached DNS names and tracked QUIC connections follow the timestamps in the file. The summary's duration and rate and each flow's `duration` still measure how long reading took. Library users get the same by calling `ctx.clock.set_capture_time` before each `handle_frame`; without it, everything follows the wall clock.

## TLS and QUIC output

- `ja4` and `ja4s` follow the [FoxIO specification](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md), leaving out GREASE values everywhere, including the signature algorithms.
- `ech_hrr_confirmation=true` marks a HelloRetryRequest with an ECH extension. It holds either proof that the server accepted ECH or random bytes; only the client can tell which.
- TLS over TCP is read only if the record is complete in one segment. QUIC hellos are put back together from any number of Initial packets.
- A spin-bit `rtt` is the time between two changes of the bit, so the first change shows none. Endpoints may set the bit at random, so treat it as a hint.
- Unfinished QUIC handshakes share 64 MiB; past that, the oldest are dropped.

## Flags

| Flag | Meaning |
| --- | --- |
| `-i, --interface <IF>` | Network interface to capture |
| `-r, --read <FILE>` | Read a `.pcap` or `.pcapng` file instead of an interface |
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
