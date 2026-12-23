# net_resolver fuzz targets

[`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) harness for `http` and `message` parsers (exposed under `cfg(fuzzing)`):

- `parse_a_records` — `message::parse_response` on arbitrary DNS response bytes.
- `build_query` — `message::build_query` on arbitrary domain names (guards the 63-byte label and 255-byte wire-name limits).
- `read_response` — `http::read_response` on arbitrary HTTP/1.1 `Content-Length` and `Transfer-Encoding: chunked` streams.

## Run

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run parse_a_records
cargo +nightly fuzz run build_query
cargo +nightly fuzz run read_response
```

Requires nightly Rust and `libFuzzer` on Linux, macOS, or WSL (unsupported on native Windows; excluded from the Cargo workspace).
