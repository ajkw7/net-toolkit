# net_sniffer fuzz targets

Standard [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) layout,
covering this crate's two untrusted-input boundaries.

- `handle_frame` drives the full dissection pipeline (Ethernet -> VLAN ->
  ARP/IPv4/IPv6 -> TCP/UDP/ICMP/ICMPv6 -> DNS/HTTP/TLS ClientHello SNI)
  with a raw frame off the wire — every byte a real capture hands to
  `handle_frame` is attacker-controlled.
- `pcap_reader` drives `pcap::PcapReader::from_reader`/`next_record`
  against arbitrary bytes — the parser for a `.pcap` file that may not
  have come from this tool's own `PcapWriter`.

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run handle_frame
cargo +nightly fuzz run pcap_reader
```

Needs a nightly toolchain and libFuzzer, which `cargo-fuzz` does not
support on native Windows — run this from Linux, macOS, or WSL. Not
build-verified as part of this workspace's normal `cargo build`/`test`
(the `fuzz/` package deliberately isn't a workspace member, and isn't
installed on the machine this was written on).
