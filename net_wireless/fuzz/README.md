# net_wireless Fuzz Targets

[`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) harness for untrusted wire-byte parsers (also covered by `proptest` in `../tests/property_parsing.rs`):

- `sixlowpan_decompress`
- `sixlowpan_reassemble`
- `lorawan_parse_data_message`
- `hdlc_unstuff`

## Run

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run sixlowpan_decompress
cargo +nightly fuzz run sixlowpan_reassemble
cargo +nightly fuzz run lorawan_parse_data_message
cargo +nightly fuzz run hdlc_unstuff
```

Requires nightly Rust and `libFuzzer` on Linux, macOS, or WSL (unsupported on native Windows; excluded from the Cargo workspace).
