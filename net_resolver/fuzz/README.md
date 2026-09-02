# net_resolver fuzz targets

Standard [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) layout,
covering this crate's own hand-rolled parsing — not `dns_parser` or
`rustls`, which it delegates the actual DNS wire format and TLS to.

- `parse_a_records` drives `message::parse_a_records` against an
  arbitrary DNS message body, as a DoH/DoT server would return it.
- `build_query` drives `message::build_query` against an arbitrary
  (not just valid-UTF8-guaranteed) name string — the validation that
  stands between caller input and the vendored `dns_parser::Builder`,
  which panics on a 63-byte label rather than erroring.
- `read_response` drives `http::read_response`, this crate's own
  HTTP/1.1 response reader, against arbitrary bytes wrapped in a
  `Cursor` — covers both its `Content-Length` and
  `Transfer-Encoding: chunked` body-reading paths.

`http`/`message` are otherwise private modules (this crate's real
public API is `doh`/`dot`, not raw wire/HTTP access); `lib.rs` exposes
them only under `cfg(fuzzing)`, which `cargo fuzz` sets automatically
when building this crate as `fuzz/`'s path dependency.

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run parse_a_records
cargo +nightly fuzz run build_query
cargo +nightly fuzz run read_response
```

Needs a nightly toolchain and libFuzzer, which `cargo-fuzz` does not
support on native Windows — run this from Linux, macOS, or WSL. Not
build-verified as part of this workspace's normal `cargo build`/`test`
(the `fuzz/` package deliberately isn't a workspace member, and isn't
installed on the machine this was written on).
