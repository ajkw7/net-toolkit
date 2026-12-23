# net_rns_file_transfer fuzz targets

[`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) harness. Targets:

- `parse_rns_packet`: Reticulum packets, as they arrive from the network.
- `parse_rns_resource_adv`: resource advertisements, as a peer sends them over a link.
- `parse_inbound`: the JSON form of `protocol::Inbound`.

## Run

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run parse_rns_packet
```

Requires nightly Rust and `libFuzzer` on Linux, macOS, or WSL (unsupported on native Windows; excluded from the Cargo workspace).
