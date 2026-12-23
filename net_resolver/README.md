# net_resolver

Library-only encrypted DNS resolver (`cli::Args` defines `clap` arguments for embedding binaries) supporting:

- **DNS-over-HTTPS (RFC 8484)** over **HTTP/1.1**, **HTTP/2** (`h2`, falling back to HTTP/1.1 if the server doesn't choose `h2`), and **HTTP/3** (`h3` over QUIC).
- **DNS-over-TLS (RFC 7858)** with RFC 7766 single-write length-prefixed framing.
- **DNS-over-QUIC (RFC 9250)** over `quinn` (port 853, ALPN `doq`, message ID `0`).
- **OS native root certificates** via `rustls-native-certs` by default (`RootCertPolicy::Native`, cached in a `OnceLock`), with optional `webpki-roots` Cargo feature (`NativeWithWebpkiFallback`, `Webpki`) and `RootCertPolicy::Custom(Arc<RootCertStore>)`.
- **General DNS records, `AAAA`, and EDNS0** (`QueryOptions`, `DnsResponse`, `DnsRecord`, `RecordData`, CNAME chain chasing with loop detection).
- **TTL-aware caching** (`DnsCache`, bounded capacity with expired-first + oldest eviction). Negative answers, including a CNAME whose target has no data, are cached as RFC 2308 says; without an SOA record they aren't cached.
- **Retries, exponential backoff, and upstream failover** (`Resolver`, `ResolverConfig`, `UpstreamConfig`, `RetryPolicy`), plus dual-stack `A` + `AAAA` merging via `resolve_ips`. The next upstream is tried after any unusable answer: an error code, a truncated or malformed message, or failed DNSSEC validation. `NXDOMAIN` is an answer, so it isn't.
- **DNSSEC validation** (`DnssecMode::Validate`), see below.

Every timeout covers the whole request: looking up the server's name, connecting (over HTTP/2, HTTP/3 and DoQ, a silent address is overtaken by the next after 250 ms; over DoT and HTTP/1.1 each gets a share of the time), TLS, and reading.

`resolve_a`, `resolve_aaaa`, `resolve_ips` and the `extract_*` methods return `ResolverError::DnsRcode` for `NXDOMAIN`, and an empty list for a name that exists without such records. `resolve_ips` fails if one of its two lookups failed and the other found nothing.

## DNSSEC

`DnssecMode::Validate` starts at the built-in IANA root trust anchors (KSK-2017 `20326` and KSK-2024 `38696`, or `ResolverConfig::trust_anchors`), fetches the `DS` and `DNSKEY` records of each zone down to the one the answer is in, through the same upstream, and checks every signature on the way with `ring`. The result is one of:

- **`Secure`**: signed all the way. The response then holds only the records that were validated.
- **`Insecure`**: a signed parent zone proves that the zone is unsigned, or the zone is signed only in ways that aren't supported. NSEC3 opt-out, as in `com` and `org`, makes even `NXDOMAIN` insecure.
- **`ResolverError::DnssecFailed`** with the reason: bogus. This includes missing signatures and anything else that isn't proven either way.

Denials (`NXDOMAIN`, no such type, wildcard answers, missing `DS`) need matching NSEC or NSEC3 proofs. Supported are RSA/SHA-256 and SHA-512 (algorithms 8 and 10), ECDSA P-256 and P-384 (13, 14) and Ed25519 (15); not Ed448 or the deprecated RSA/SHA-1. Zones using more than 150 NSEC3 iterations count as unsigned (RFC 9276).

A first lookup takes several extra queries, each on its own connection; authenticated zones are then remembered for up to an hour. `ValidationLimits` bounds the queries, signature checks and time. The system clock must be right.

`DnssecMode::AdFlagOnly` trusts the upstream's own verdict instead.

## Quick start

```rust,no_run
use net_resolver::{Resolver, ResolverConfig, UpstreamConfig};

let resolver = Resolver::new(ResolverConfig {
    upstreams: vec![
        UpstreamConfig::doh("cloudflare-dns.com"),
        UpstreamConfig::dot("dns.google"),
        UpstreamConfig::doq("dns.adguard-dns.com"),
    ],
    ..ResolverConfig::default()
})?;

let ips = resolver.resolve_ips("example.com")?;
# Ok::<(), net_resolver::ResolverError>(())
```

Single-shot helpers remain available directly:

- `doh::resolve_a`, `doh::resolve_a_via`, `doh::resolve_aaaa`, `doh::resolve_ips`, `doh::resolve_records`
- `dot::resolve_a`, `dot::resolve_a_via`, `dot::resolve_aaaa`, `dot::resolve_ips`, `dot::resolve_records`
- `doq::resolve_a`, `doq::resolve_a_via`, `doq::resolve_aaaa`, `doq::resolve_ips`, `doq::resolve_records`

## Cargo features

- `default = []`: trusts the OS native certificate store (`rustls-native-certs`). If zero valid root certificates are found, returns a descriptive `ResolverError::TlsSetup`.
- `webpki-roots`: enables `RootCertPolicy::NativeWithWebpkiFallback` and `RootCertPolicy::Webpki`.

## Testing

```sh
cargo clippy -p net_resolver --all-targets -- -D warnings
cargo test -p net_resolver
cargo test -p net_resolver --features webpki-roots
cargo run --example live_check -p net_resolver   # manual live query against public servers
cargo run --example dnssec_check -p net_resolver # manual DNSSEC validation of real zones
```

See [fuzz/README.md](fuzz/README.md) for `cargo-fuzz` targets.
