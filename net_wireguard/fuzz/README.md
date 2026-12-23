# net_wireguard fuzz targets

[`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) harness for `parse_wire_message` (`message` wire parsers exposed under `cfg(fuzzing)`), covering unauthenticated UDP packet parsing prior to decryption or MAC verification.

## Run

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run parse_wire_message
```

Requires nightly Rust and `libFuzzer` on Linux, macOS, or WSL (unsupported on native Windows; excluded from the Cargo workspace).
