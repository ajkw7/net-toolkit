# net_traceroute Fuzz Targets

[`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) harness for `packet::parse_reply` (exposed under `cfg(fuzzing)`), parsing raw IPv4 ICMP replies (Time Exceeded, Echo Reply, Destination Unreachable) and embedded probe payloads.

## Run

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run parse_reply
```

Requires nightly Rust and `libFuzzer` on Linux, macOS, or WSL (unsupported on native Windows; excluded from the Cargo workspace).
