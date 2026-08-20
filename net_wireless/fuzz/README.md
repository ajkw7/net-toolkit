# net_wireless fuzz targets

Standard [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) layout,
targeting the parsers that run directly on untrusted wire bytes
(6LoWPAN header decompression and reassembly, LoRaWAN data-message
parsing, HDLC-lite unframing). The same functions have proptest
coverage in `../tests/property_parsing.rs`.

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run sixlowpan_decompress
cargo +nightly fuzz run sixlowpan_reassemble
cargo +nightly fuzz run lorawan_parse_data_message
cargo +nightly fuzz run hdlc_unstuff
```

Needs a nightly toolchain and libFuzzer, which `cargo-fuzz` does not
support on native Windows — run these from Linux, macOS, or WSL. Not
build-verified as part of this workspace's normal `cargo build`/`test`
(the `fuzz/` package deliberately isn't a workspace member, and isn't
installed on the machine this was written on).
