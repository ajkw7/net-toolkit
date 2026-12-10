# net_resolver fuzz targets

[`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) harness for this crate's custom parsers (`http` and `message` modules are exposed under `cfg(fuzzing)`):

- `parse_a_records`: `message::parse_a_records` on arbitrary DNS response bytes.
- `build_query`: `message::build_query` on arbitrary bytes/names (guards the 63-byte label limit before `dns_parser::Builder`).
- `read_response`: `http::read_response` on arbitrary HTTP/1.1 `Content-Length` and `Transfer-Encoding: chunked` streams.

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run parse_a_records
cargo +nightly fuzz run build_query
cargo +nightly fuzz run read_response
```

Requires nightly Rust and `libFuzzer` on Linux, macOS, or WSL (not supported on native Windows; excluded from the Cargo workspace).
