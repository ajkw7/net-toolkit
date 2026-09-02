# net_wireguard fuzz targets

Standard [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) layout,
targeting `message`'s wire-format parsers — the part of this crate that
runs directly on bytes read off a UDP socket, before any decryption or
MAC verification. `message` is otherwise a private module (this crate's
real public API is `Device`, not raw wire access); `lib.rs` exposes it
only under `cfg(fuzzing)`, which `cargo fuzz` sets automatically when
building this crate as `fuzz/`'s path dependency.

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run parse_wire_message
```

Needs a nightly toolchain and libFuzzer, which `cargo-fuzz` does not
support on native Windows — run this from Linux, macOS, or WSL. Not
build-verified as part of this workspace's normal `cargo build`/`test`
(the `fuzz/` package deliberately isn't a workspace member, and isn't
installed on the machine this was written on).
