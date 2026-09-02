# net_mdns fuzz targets

Standard [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) layout,
targeting `record::merge_records_into` — the logic that folds a parsed
mDNS/DNS-SD packet's answers into this crate's own tracked-instance
state (`browse()`/`Browser`'s accumulator), fed a real
`dns_parser::Packet` parsed from arbitrary bytes the way one off real
multicast traffic would be. `merge_records_into` is otherwise
`pub(crate)`-only; `record.rs` exposes a `fuzz_merge_records_into`
wrapper only under `cfg(fuzzing)`, which `cargo fuzz` sets automatically
when building this crate as `fuzz/`'s path dependency.

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run merge_records
```

Needs a nightly toolchain and libFuzzer, which `cargo-fuzz` does not
support on native Windows — run this from Linux, macOS, or WSL. Not
build-verified as part of this workspace's normal `cargo build`/`test`
(the `fuzz/` package deliberately isn't a workspace member, and isn't
installed on the machine this was written on).
