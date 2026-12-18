# net_mdns Fuzz Targets

[`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) harness for `record::merge_records_into` (`fuzz_merge_records_into` under `cfg(fuzzing)`), feeding parsed `dns_parser::Packet` frames into the tracked-instance accumulator.

## Run

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run merge_records
```

Requires nightly Rust and `libFuzzer` on Linux, macOS, or WSL (unsupported on native Windows; excluded from the Cargo workspace).
