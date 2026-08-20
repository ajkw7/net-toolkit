# net_rns_file_transfer fuzz targets

Standard [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) layout.
`parse_inbound` feeds arbitrary bytes to `serde_json::from_str::<Inbound>`
— this crate's actual trust boundary, since every line `BridgeClient`
reads from the `rns_bridge` subprocess's stdout goes through exactly
this parse before anything else touches it.

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run parse_inbound
```

Needs a nightly toolchain and libFuzzer, which `cargo-fuzz` does not
support on native Windows — run this from Linux, macOS, or WSL. Not
build-verified as part of this workspace's normal `cargo build`/`test`
(the `fuzz/` package deliberately isn't a workspace member, and isn't
installed on the machine this was written on).
