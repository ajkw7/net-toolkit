# net_rns_file_transfer Fuzz Targets

[`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) harness for `parse_inbound`, feeding arbitrary bytes to `serde_json::from_str::<Inbound>` (the trust boundary for `BridgeClient` reading `rns_bridge` stdout).

## Run

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run parse_inbound
```

Requires nightly Rust and `libFuzzer` on Linux, macOS, or WSL (unsupported on native Windows; excluded from the Cargo workspace).
