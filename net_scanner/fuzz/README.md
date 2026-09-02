# net_scanner fuzz targets

Standard [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) layout,
covering this crate's two reply parsers — both read straight off a raw
socket/capture channel, so every byte is attacker- or
network-controlled.

- `arp_parse_reply` drives `arp`'s ARP-reply parser against an arbitrary
  Ethernet frame.
- `icmp_parse_reply` drives `icmp`'s ICMP Echo Reply parser against an
  arbitrary raw-socket read.

Both parsers are otherwise private (`fn`, not `pub`) — this crate's real
public API is `scan()`, not raw reply parsing; each module exposes a
`fuzz_parse_reply` wrapper only under `cfg(fuzzing)`, which `cargo fuzz`
sets automatically when building this crate as `fuzz/`'s path
dependency.

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run arp_parse_reply
cargo +nightly fuzz run icmp_parse_reply
```

Needs a nightly toolchain and libFuzzer, which `cargo-fuzz` does not
support on native Windows — run this from Linux, macOS, or WSL. Not
build-verified as part of this workspace's normal `cargo build`/`test`
(the `fuzz/` package deliberately isn't a workspace member, and isn't
installed on the machine this was written on). `arp_parse_reply` also
needs the same `npcap`-on-Windows story as `arp::scan` itself — moot for
fuzzing, since `cargo-fuzz` only runs on Linux/macOS/WSL anyway, where
`arp::fuzz_parse_reply` is always compiled in.
