//! The `clap` argument shape an embedding binary would parse. This
//! crate ships as a library only — see the README — so nothing here
//! runs `Args::parse()` itself.

use crate::doh;
use clap::{Parser, ValueEnum};
use std::net::IpAddr;

/// Resolve DNS records over DoH (HTTP/1.1, HTTP/2, HTTP/3), DoT, or DoQ.
#[derive(Parser, Debug)]
#[command(name = "net_resolver", version, author)]
pub struct Args {
    /// Name to resolve.
    pub name: String,

    /// Primary resolver hostname (must present a certificate valid for this
    /// name — e.g. `cloudflare-dns.com`, `dns.google`).
    pub server: String,

    /// DNS record type to query (`A`, `AAAA`, `TXT`, `MX`, `SRV`, `CNAME`,
    /// `NS`, `PTR`, `SOA`, `CAA`, `SVCB`, `HTTPS`, `DS`, `DNSKEY`, etc.).
    #[arg(short = 't', long = "type", default_value = "A")]
    pub record_type: String,

    /// Encrypted DNS transport mode.
    #[arg(short, long, value_enum, default_value_t = Mode::Doh)]
    pub mode: Mode,

    /// HTTP protocol version for DoH (`auto`, `http1`, `http2`, `http3`).
    #[arg(long, value_enum, default_value_t = HttpVersionArg::Auto)]
    pub http_version: HttpVersionArg,

    /// DNSSEC policy (`disabled`, `ad-flag-only`, `validate`).
    #[arg(long, value_enum, default_value_t = DnssecArg::Disabled)]
    pub dnssec: DnssecArg,

    /// DoH request path (ignored for DoT/DoQ).
    #[arg(long, default_value = doh::DEFAULT_PATH)]
    pub path: String,

    /// Address to reach the primary resolver at, instead of asking the
    /// system's DNS for it. The certificate must still be valid for `server`.
    #[arg(short, long, value_name = "IP")]
    pub bootstrap: Option<IpAddr>,

    /// Optional fallback resolver hostname(s) tried in order if the primary fails.
    #[arg(long = "fallback")]
    pub fallbacks: Vec<String>,

    /// Overall timeout per attempt, in milliseconds.
    #[arg(short, long, default_value_t = 5000)]
    pub timeout_ms: u64,
}

/// Which protocol to resolve over.
#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// DNS-over-HTTPS (RFC 8484).
    Doh,
    /// DNS-over-TLS (RFC 7858).
    Dot,
    /// DNS-over-QUIC (RFC 9250).
    Doq,
}

/// HTTP protocol version selection for DoH CLI arguments.
#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpVersionArg {
    /// Prefer HTTP/2 with fallback to HTTP/1.1.
    Auto,
    /// HTTP/1.1 only.
    Http1,
    /// HTTP/2 only.
    Http2,
    /// HTTP/3 over QUIC.
    Http3,
}

/// DNSSEC mode selection for CLI arguments.
#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnssecArg {
    /// Do not request DNSSEC metadata.
    Disabled,
    /// Request `DO`/`AD` and trust the upstream resolver's `AD` bit.
    AdFlagOnly,
    /// Request `DO`/`CD` and validate signatures locally against trust anchors.
    Validate,
}
