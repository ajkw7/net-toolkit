# net_sniffer

A packet sniffer with real protocol dissection (Ethernet, ARP, IPv4/IPv6
with fragment handling, TCP, UDP, ICMP/ICMPv6, DNS, HTTP), flow tracking,
and optional `.pcap` export readable by Wireshark/tshark/tcpdump.

Live capture needs a packet-capture backend (`pnet`/libpcap) that this
crate only wires up on `cfg(not(target_os = "windows"))` — it still
builds and its unit tests still run on Windows, but there is no
Npcap/WinPcap capture path implemented there yet.

## Usage

```
netsniffer -i eth0
netsniffer -i eth0 --host 10.0.0.5 --port 443
netsniffer -i eth0 -p tcp udp dns
netsniffer -i eth0 -w capture.pcap
netsniffer -i eth0 --drop-privileges-to nobody
```

| Flag | Meaning |
|---|---|
| `-i, --interface <IF>` | Interface to capture from |
| `--host <IP>` | Only show packets to/from this host |
| `--port <PORT>` | Only show packets using this TCP/UDP port |
| `-p, --protocol <PROTO...>` | Filter to specific protocols (`tcp`, `udp`, `icmp`, `icmpv6`, `arp`, `dns`, `http`) |
| `-n, --max-packets <N>` | Stop after N frames |
| `-v, --verbose` | Extra per-protocol detail |
| `-x, --hex` | Hex dump payloads (`--hex-limit` caps bytes shown) |
| `-w, --write <FILE>` | Also write a libpcap-format file |
| `--drop-privileges-to <USER>` | Drop root right after opening the capture socket (Unix; recommended) |
| `--no-color` | Disable ANSI colors |

Capturing generally requires elevated privileges (root, or
`CAP_NET_RAW`/`CAP_NET_ADMIN` on Linux) to open a raw socket; use
`--drop-privileges-to` to shed that privilege for the rest of the run.

Ctrl+C stops capture cleanly — the run's summary, flow table, and (if
`-w` was given) the pcap file are all still flushed before exit.
