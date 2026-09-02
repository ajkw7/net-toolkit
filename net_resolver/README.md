# net_resolver

A DNS-over-HTTPS (RFC 8484) and DNS-over-TLS (RFC 7858) resolver
client. Real TLS 1.2/1.3 (`rustls`, `ring` crypto provider — see
"Design notes"), a real hand-rolled HTTP/1.1 client for DoH, and real
RFC 1035 wire-format DNS messages via `dns_parser` (already a workspace
dependency, used the same way by `net_mdns`/`net_sniffer`).

This crate ships as a library only — no `net_resolver` binary is built
from this repo. `cli::Args` is the `clap` shape an embedding binary
would parse.

## Quick start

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

`dot::resolve_a(name, server, timeout)` is the DNS-over-TLS equivalent
— same shape, no path argument (DoT has no concept of one).

## Design notes

- **`ring`, not the default `aws-lc-rs`.** `rustls` 0.23's default
  crypto provider needs a C/CMake/NASM toolchain to build on some
  platforms; nothing else in this workspace needs one. `ring` builds
  with just a Rust toolchain, at the cost of being a somewhat smaller,
  less actively-developed project than `aws-lc-rs` — an acceptable
  tradeoff for this crate's minimal-build-friction goal.
- **`webpki-roots`, not `rustls-native-certs`.** A compiled-in root
  bundle rather than reading the OS trust store — no per-call syscalls,
  but also no live updates between this crate's own version bumps or
  awareness of anything the OS has locally distrusted. See "Known gaps".
- **DoH's ALPN is pinned to `http/1.1`.** Without it, a real DoH server
  may negotiate HTTP/2 by default, which this crate's hand-rolled
  parser (RFC 9112, not RFC 9113) can't read.
- **DoH's response parser handles both `Content-Length` and
  `Transfer-Encoding: chunked`** (RFC 9112 §6) — real DoH servers use
  either, and only testing against ones that happen to prefer
  `Content-Length` would leave the chunked path unverified until a
  different server hit it in production.
- **No `reqwest`/`hyper` dependency.** RFC 8484's POST method is simple
  enough that a full HTTP client is more than this crate needs — same
  reasoning `net_mdns` gives for hand-rolling DNS resource records
  instead of depending on more crate surface than the job requires.

## Known gaps

- **`A` records only** — no `AAAA`/other query types. `message.rs`'s
  `build_query`/`parse_a_records` would need a `qtype` parameter and a
  broader `RData` match to extend.
- **Root bundle only updates with this crate's own releases**, unlike
  an OS trust store — see "Design notes" above.
- **No response caching, retries, or fallback between servers** — one
  query, one connection, one answer or one error.

## Testing

```sh
cargo test -p net_resolver
cargo run --example live_check -p net_resolver
```

Unit tests cover DNS message building/parsing (including reproducing
`dns_parser`'s own known-answer vector) and HTTP/1.1 response parsing
(`Content-Length`, chunked, and EOF-terminated bodies; malformed and
over-limit input) — all offline, no network needed. `live_check` is a
manual, non-CI example that resolves `example.com` against real public
DoH/DoT resolvers, for an end-to-end sanity check beyond what
self-contained unit tests can prove.
