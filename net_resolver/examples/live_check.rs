//! Manual live-network verification against real public resolvers —
//! not part of the test suite (network access isn't guaranteed/stable
//! enough for CI), just a one-off sanity check that the TLS/HTTP/DNS
//! wiring actually interoperates with real servers, not just itself.
//! Run with `cargo run --example live_check -p net_resolver`.

use net_resolver::{doh, dot};
use std::time::Duration;

fn main() {
    let timeout = Duration::from_secs(5);

    println!("DoH: example.com via cloudflare-dns.com ...");
    match doh::resolve_a(
        "example.com",
        "cloudflare-dns.com",
        doh::DEFAULT_PATH,
        timeout,
    ) {
        Ok(addrs) => println!("  OK: {addrs:?}"),
        Err(e) => println!("  FAILED: {e}"),
    }

    println!("DoH: example.com via dns.google ...");
    match doh::resolve_a("example.com", "dns.google", doh::DEFAULT_PATH, timeout) {
        Ok(addrs) => println!("  OK: {addrs:?}"),
        Err(e) => println!("  FAILED: {e}"),
    }

    println!("DoT: example.com via cloudflare-dns.com ...");
    match dot::resolve_a("example.com", "cloudflare-dns.com", timeout) {
        Ok(addrs) => println!("  OK: {addrs:?}"),
        Err(e) => println!("  FAILED: {e}"),
    }

    println!("DoT: example.com via dns.google ...");
    match dot::resolve_a("example.com", "dns.google", timeout) {
        Ok(addrs) => println!("  OK: {addrs:?}"),
        Err(e) => println!("  FAILED: {e}"),
    }
}
