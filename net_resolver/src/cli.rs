//! The `clap` argument shape an embedding binary would parse. This
//! crate ships as a library only — see the README — so nothing here
//! runs `Args::parse()` itself.

use crate::doh;
use clap::{Parser, ValueEnum};

/// Resolve a name's `A` records over DoH or DoT.
#[derive(Parser, Debug)]
#[command(name = "net_resolver", version, author)]
pub struct Args {
    /// Name to resolve.
    pub name: String,

    /// Resolver hostname (must present a certificate valid for this
    /// name — e.g. `cloudflare-dns.com`, `dns.google`).
    pub server: String,

    /// DoH or DoT.
    #[arg(short, long, value_enum, default_value_t = Mode::Doh)]
    pub mode: Mode,

    /// DoH request path (ignored for DoT).
    #[arg(long, default_value = doh::DEFAULT_PATH)]
    pub path: String,

    /// Overall timeout, in milliseconds.
    #[arg(short, long, default_value_t = 5000)]
    pub timeout_ms: u64,
}

/// Which protocol to resolve over.
#[derive(ValueEnum, Debug, Clone, Copy)]
pub enum Mode {
    /// DNS-over-HTTPS (RFC 8484).
    Doh,
    /// DNS-over-TLS (RFC 7858).
    Dot,
}
