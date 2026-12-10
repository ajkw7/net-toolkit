# net_sniffer fuzz targets

[`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) harness for this crate's two untrusted-input boundaries:

- `handle_frame`: full packet dissection (Ethernet -> VLAN -> ARP/IPv4/IPv6 -> TCP/UDP/ICMP/ICMPv6 -> DNS/HTTP/TLS ClientHello SNI) on raw wire bytes.
- `pcap_reader` / `pcapng_reader`: `PcapReader` and `PcapNgReader` on arbitrary `.pcap`/`.pcapng` bytes.

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run handle_frame
cargo +nightly fuzz run pcap_reader
cargo +nightly fuzz run pcapng_reader
```

Requires nightly Rust and `libFuzzer` on Linux, macOS, or WSL (not supported on native Windows; excluded from the Cargo workspace).
