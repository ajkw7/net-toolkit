# net_resolver

Library-only DNS-over-HTTPS (RFC 8484) and DNS-over-TLS (RFC 7858) resolver (`cli::Args` defines `clap` arguments for embedding binaries). Uses `rustls` (TLS 1.2/1.3 with `ring` and `webpki-roots`), a built-in HTTP/1.1 client for DoH, and `dns_parser` for RFC 1035 wire messages.

## Quick Start

```rust,no_run
use net_resolver::doh;
use std::time::Duration;

let addrs = doh::resolve_a(
    "example.com",
    "cloudflare-dns.com",
    doh::DEFAULT_PATH,
    Duration::from_secs(5),
)?;
# Ok::<(), net_resolver::ResolverError>(())
```

Use `dot::resolve_a(name, server, timeout)` for DNS-over-TLS.

## Design and Limits

- **`ring` + `webpki-roots`**: builds with Rust only (no C/CMake/NASM toolchain needed for `aws-lc-rs`) and avoids OS trust-store syscalls, meaning root CAs update only with crate releases.
- **Built-in HTTP/1.1 client**: pins ALPN to `http/1.1` (RFC 9112 §6, supporting `Content-Length` and `Transfer-Encoding: chunked`) instead of pulling in `reqwest`/`hyper`.
- **Gaps**: resolves `A` records only (no `AAAA`/other types); no caching, retries, or server fallback.

## Testing

```sh
cargo test -p net_resolver
cargo run --example live_check -p net_resolver   # manual live query against public DoH/DoT servers
```

See [fuzz/README.md](fuzz/README.md) for `cargo-fuzz` targets.
