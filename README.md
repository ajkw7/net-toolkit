# net_toolkit

Workspace of Rust networking library crates. Real protocol implementations; see each crate's README for scope.

## Requirements

Rust `1.98` MSRV. Linux system dependencies:

```sh
sudo apt-get install -y libpcsclite-dev libdbus-1-dev pkg-config libudev-dev
(cd net_ssh_guard/ebpf && rustup toolchain install)  # nightly pinned in rust-toolchain.toml
cargo binstall bpf-linker@0.13.0
```

`bpf-linker` is installed prebuilt with [cargo-binstall](https://github.com/cargo-bins/cargo-binstall), since building it from source needs a matching LLVM; its [README](https://github.com/aya-rs/bpf-linker#installation) lists other ways to get it.

Windows live capture (`net_sniffer`) and ARP scan (`net_scanner`) require `--features npcap`; `net_ssh_guard` eBPF/XDP requires Linux. Parsers include `cargo-fuzz` targets under `fuzz/`.

## Quick start

```sh
cargo build --workspace
```

## Packages

| Package | Purpose |
| --- | --- |
| [`net_dns`](net_dns/README.md) | DNS and mDNS message parser (including EDNS0, DNSSEC, and SVCB/HTTPS records) |
| [`net_mdns`](net_mdns/README.md) | mDNS and DNS-SD service discovery |
| [`net_resolver`](net_resolver/README.md) | DoH (HTTP/1.1, HTTP/2, HTTP/3), DoT, and DoQ (RFC 9250) resolver with A/AAAA, caching, retries, fallback, DNSSEC validation, and OS native root certs |
| [`net_rf_mapper`](net_rf_mapper/README.md) | 3D viewer for RF signal strength |
| [`net_rns_file_transfer`](net_rns_file_transfer/README.md) | Pure-Rust chunked resumable file transfer over Reticulum (RNS) |
| [`net_scanner`](net_scanner/README.md) | ARP, NDP, ICMP/ICMPv6, and TCP connect scanner for IPv4/IPv6 LANs |
| [`net_sniffer`](net_sniffer/README.md) | Packet dissector (TLS/ECH/JA4, QUIC v1/v2, DNS SVCB/HTTPS correlation), flow tracker, and capture files |
| [`net_ssh_guard`](net_ssh_guard/README.md) | Bans hosts that keep failing SSH logins |
| [`net_traceroute`](net_traceroute/README.md) | IPv4/IPv6 ICMP, UDP, and TCP Paris-style traceroute |
| [`net_wireguard`](net_wireguard/README.md) | WireGuard-compatible VPN tunnel |
| [`net_wireless`](net_wireless/README.md) | Protocol codecs and drivers for eleven wireless modes |

## Testing

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
```

## Documentation

- [CONTRIBUTING.md](CONTRIBUTING.md)
- [SECURITY.md](SECURITY.md)

## License

Apache-2.0 ([LICENSE](LICENSE), [NOTICE](NOTICE)). `net_ssh_guard/ebpf` is dual-licensed `MIT OR Apache-2.0` (declaring `Dual MIT/GPL` in its ELF license section for the Linux kernel verifier).
