# net_traceroute fuzz targets

Standard [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) layout,
targeting `packet::parse_reply` — the parser for a raw IPv4 ICMP packet
read back off the traceroute socket (Time Exceeded, Echo Reply, or
Destination Unreachable, each with an embedded copy of the original
probe to match against). `packet` is otherwise a private module (this
crate's real public API is `trace`, not raw reply parsing); `lib.rs`
exposes it only under `cfg(fuzzing)`, which `cargo fuzz` sets
automatically when building this crate as `fuzz/`'s path dependency.

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run parse_reply
```

Needs a nightly toolchain and libFuzzer, which `cargo-fuzz` does not
support on native Windows — run this from Linux, macOS, or WSL. Not
build-verified as part of this workspace's normal `cargo build`/`test`
(the `fuzz/` package deliberately isn't a workspace member, and isn't
installed on the machine this was written on).
