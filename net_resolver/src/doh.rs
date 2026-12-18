//! DNS-over-HTTPS (RFC 8484): a DNS message POSTed over hand-rolled
//! HTTP/1.1 inside a TLS connection that offers `http/1.1` via ALPN,
//! so the server never tries to negotiate HTTP/2 against this crate's
//! HTTP/1.1-only client.

use crate::error::ResolverError;
use crate::{http, message, tls};
use std::net::Ipv4Addr;
use std::time::Duration;

/// The IANA-assigned port for DNS-over-HTTPS (it's just HTTPS).
pub const PORT: u16 = 443;
/// RFC 8484's own example path, and what every major public resolver
/// (Cloudflare, Google, Quad9) actually serves at.
pub const DEFAULT_PATH: &str = "/dns-query";

/// RFC 8484 §4.1 recommends ID 0 for DoH (HTTP already correlates
/// request and response, and it keeps messages cache-friendly).
const QUERY_ID: u16 = 0;

/// Resolves `name`'s `A` records against `server` (a DoH resolver's
/// hostname — used both to connect and to verify its certificate) at
/// `path` (see [`DEFAULT_PATH`]) over DNS-over-HTTPS.
///
/// # Errors
/// Returns [`ResolverError::TlsSetup`]/[`ResolverError::Connect`]/
/// [`ResolverError::TlsIo`] for TLS/connection failures,
/// [`ResolverError::Http`] for a malformed or unsuccessful HTTP
/// response, or [`ResolverError::DnsMessage`] if the response body
/// doesn't parse as a well-formed DNS message.
pub fn resolve_a(
    name: &str,
    server: &str,
    path: &str,
    timeout: Duration,
) -> Result<Vec<Ipv4Addr>, ResolverError> {
    let query = message::build_query(name, QUERY_ID)?;
    let mut stream = tls::connect(server, PORT, &[b"http/1.1"], timeout)?;

    http::write_post_request(&mut stream, server, path, &query)?;
    let body = http::read_response(&mut stream)?;

    message::parse_response(&body, QUERY_ID, name)
}
