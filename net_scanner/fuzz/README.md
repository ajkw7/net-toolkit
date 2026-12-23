# net_scanner fuzz targets

[`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) harness for the two raw reply parsers (exposed via `fuzz_parse_reply` under `cfg(fuzzing)`):

- `arp_parse_reply` — ARP reply parser on arbitrary Ethernet frames (always compiled on Linux/macOS/WSL).
- `icmp_parse_reply` — ICMP Echo Reply parser on arbitrary raw-socket reads.

## Run

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run arp_parse_reply
cargo +nightly fuzz run icmp_parse_reply
```

Requires nightly Rust and `libFuzzer` on Linux, macOS, or WSL (unsupported on native Windows; excluded from the Cargo workspace).
