//! Manual check of `DnssecMode::Validate` against real zones and public
//! resolvers; like `live_check`, not part of the test suite.
//! Run with `cargo run --example dnssec_check -p net_resolver [NAME TYPE]`,
//! TYPE being a number.

use net_resolver::{DnssecMode, Resolver, ResolverConfig, ResolverError, UpstreamConfig};
use std::time::Instant;

/// Name, type, and what to expect.
const CASES: &[(&str, u16, &str)] = &[
    ("example.com", 1, "secure"),
    ("cloudflare.com", 1, "secure"),
    ("www.cloudflare.com", 28, "secure"),
    ("ietf.org", 15, "secure"),
    ("nic.cz", 2, "secure"),
    ("com", 43, "secure"),
    (".", 2, "secure"),
    ("google.com", 1, "insecure (unsigned)"),
    ("www.github.com", 1, "insecure (unsigned)"),
    ("dnssec-failed.org", 1, "bogus"),
    ("rhybar.cz", 1, "bogus"),
    ("no-such-name.ietf.org", 1, "secure denial"),
    ("no-such-name.nic.cz", 1, "secure denial"),
    ("no-such-tld-here", 1, "secure denial"),
    ("ietf.org", 33, "secure denial (no such type)"),
    ("example.com", 33, "secure denial (no such type)"),
];

fn main() -> Result<(), ResolverError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let custom = match args.as_slice() {
        [name, qtype] => qtype.parse().ok().map(|t| (name.as_str(), t, "?")),
        _ => None,
    };
    let cases = custom.map_or_else(|| CASES.to_vec(), |case| vec![case]);

    for upstream in [
        UpstreamConfig::doh("cloudflare-dns.com"),
        UpstreamConfig::doh("dns.google"),
        UpstreamConfig::dot("dns.quad9.net"),
    ] {
        println!("{}:", upstream.server);
        let resolver = Resolver::new(ResolverConfig {
            upstreams: vec![upstream],
            dnssec_mode: DnssecMode::Validate,
            ..ResolverConfig::default()
        })?;
        for (name, qtype, expected) in &cases {
            let start = Instant::now();
            let result = match resolver.resolve(name, *qtype) {
                Ok(r) => format!(
                    "{:?} {} with {} answer records",
                    r.dnssec_status,
                    r.rcode,
                    r.answers.len()
                ),
                Err(e) => e.to_string(),
            };
            let ms = start.elapsed().as_millis();
            println!("  {name} {qtype}: {result} [expected {expected}, {ms} ms]");
        }
    }
    Ok(())
}
