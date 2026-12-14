# net_toolkit

Workspace of independent Rust networking library crates (plus one Python helper process). Tools implement real protocols without simulating missing hardware or network behavior; see each crate's README for implemented scope and extension points.

## Quick Start

Requires Rust `1.97` MSRV (`rustup`) and Python `3.10+` (only for `rns_bridge`). On Linux, install system libraries for `pcsc` NFC, `btleplug` BLE, and `net_ssh_guard` eBPF/XDP (macOS and Windows use native OS APIs and compile out eBPF):

```sh
sudo apt-get install -y clang libelf-dev zlib1g-dev libpcsclite-dev libdbus-1-dev pkg-config libudev-dev
```

```sh
cargo build --workspace
pip install -r rns_bridge/requirements.txt
```

`scripts/build.sh` and `scripts/install.sh` run both steps on bash/WSL. Platform-gated features: `net_sniffer` live capture and `net_scanner` ARP scan on Windows require `--features npcap`, and `net_ssh_guard` eBPF/XDP requires Linux (`cfg(target_os = "linux")`).

## Packages

| Crate / Package | Purpose |
| --- | --- |
| [`net_mdns`](net_mdns) | mDNS (RFC 6762) / DNS-SD (RFC 6763) multicast service discovery and advertising |
| [`net_sniffer`](net_sniffer) | Cross-platform packet dissector (Ethernet, ARP, IPv4/IPv6, TCP, UDP, ICMP/ICMPv6, DNS, mDNS, DHCP, HTTP, TLS, QUIC), flow tracking, `.pcap` export |
| [`net_ssh_guard`](net_ssh_guard) | Tails `sshd` logs and bans IPs/subnets via `nftables` or Linux eBPF/XDP with GeoIP-aware escalation |
| [`net_traceroute`](net_traceroute) | IPv4 ICMP Echo traceroute (RFC 792) |
| [`net_wireguard`](net_wireguard) | WireGuard-compatible VPN tunnel (Noise_IKpsk2, ChaCha20-Poly1305, cross-platform TUN) |
| [`net_wireless`](net_wireless) | Protocol codecs and host drivers for 6LoWPAN, LoRaWAN, Thread, Zigbee, Bluetooth classic/BLE, NFC/RFID, Wi-Fi HaLow, Cellular, and Satellite |
| [`net_rf_mapper`](net_rf_mapper) | 3D RF signal-strength voxel viewer (`wgpu` + `winit`) |
| [`net_resolver`](net_resolver) | DNS-over-HTTPS (RFC 8484) and DNS-over-TLS (RFC 7858) resolver |
| [`net_rns_file_transfer`](net_rns_file_transfer) | Reticulum (RNS) file-transfer client library over a JSON subprocess bridge |
| [`net_scanner`](net_scanner) | Active IPv4 LAN scanner (ARP sweep, ICMP ping sweep, TCP connect-scan) |
| [`rns_bridge`](rns_bridge) | Python helper process wrapping upstream RNS `Link`/`Resource` over stdio JSON |

## Testing and Fuzzing

Run all four CI checks (`scripts/ci.sh` mirrors these on Linux; `cargo doc` catches broken intra-doc links):

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
```

Crates parsing untrusted bytes (`net_wireless`, `net_sniffer`, `net_rns_file_transfer`, `net_wireguard`, `net_mdns`, `net_resolver`, `net_scanner`, `net_traceroute`) include `cargo-fuzz` targets under `fuzz/` (see each `fuzz/README.md` or `.github/workflows/fuzz-wf.yml`).

## License and References

- Licensed under the Apache License, Version 2.0 ([LICENSE](LICENSE), [NOTICE](NOTICE)), except `net_ssh_guard/ebpf/ssh_monitor.bpf.c` (GPL-2.0-only for Linux kernel eBPF compatibility; see [NOTICE](NOTICE)).
- See [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), and [CHANGELOG.md](CHANGELOG.md).
