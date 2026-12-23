//! Manual live-network verification against real public resolvers —
//! not part of the test suite (network access isn't guaranteed/stable
//! enough for CI), just a one-off sanity check that the TLS/HTTP/QUIC/DNS
//! wiring actually interoperates with real servers.
//! Run with `cargo run --example live_check -p net_resolver`.

use net_resolver::{
    HttpVersion, QueryOptions, Resolver, ResolverConfig, Transport, UpstreamConfig, doh, doq, dot,
};
use std::time::Duration;

fn main() {
    let timeout = Duration::from_secs(5);

    println!("DoH/Auto (H2/H1): example.com via cloudflare-dns.com ...");
    match doh::resolve_ips(
        "example.com",
        "cloudflare-dns.com",
        None,
        doh::DEFAULT_PATH,
        HttpVersion::Auto,
        timeout,
    ) {
        Ok(addrs) => println!("  OK: {addrs:?}"),
        Err(e) => println!("  FAILED: {e}"),
    }

    println!("DoH/H3: example.com via cloudflare-dns.com ...");
    match doh::resolve_ips(
        "example.com",
        "cloudflare-dns.com",
        None,
        doh::DEFAULT_PATH,
        HttpVersion::Http3,
        timeout,
    ) {
        Ok(addrs) => println!("  OK: {addrs:?}"),
        Err(e) => println!("  FAILED: {e}"),
    }

    println!("DoT: example.com via dns.google ...");
    match dot::resolve_ips("example.com", "dns.google", None, timeout) {
        Ok(addrs) => println!("  OK: {addrs:?}"),
        Err(e) => println!("  FAILED: {e}"),
    }

    println!("DoQ: example.com via dns.adguard-dns.com ...");
    match doq::resolve_records(
        "example.com",
        1,
        "dns.adguard-dns.com",
        None,
        QueryOptions::default(),
        timeout,
    ) {
        Ok(resp) => println!("  OK: {:?}", resp.extract_a()),
        Err(e) => println!("  FAILED: {e}"),
    }

    println!("Stateful Resolver (fallback + cache): example.com ...");
    let resolver = Resolver::new(ResolverConfig {
        upstreams: vec![
            UpstreamConfig::doh("cloudflare-dns.com"),
            UpstreamConfig {
                server: "dns.google".to_string(),
                bootstrap: None,
                port: None,
                transport: Transport::Dot,
            },
        ],
        timeout,
        ..ResolverConfig::default()
    });
    match resolver.and_then(|r| r.resolve_ips("example.com")) {
        Ok(addrs) => println!("  OK: {addrs:?}"),
        Err(e) => println!("  FAILED: {e}"),
    }
}
