//! DNS-over-HTTPS (RFC 8484): supports HTTP/1.1, HTTP/2 (ALPN `h2` with
//! fallback to `http/1.1`), and HTTP/3 (ALPN `h3` over QUIC).

use crate::doq::merge_ip_results;
use crate::error::ResolverError;
use crate::message::{self, DnsResponse, QueryOptions};
use crate::tls::{self, RootCertPolicy};
use crate::{http, http2, http3};
use net_dns::Type;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

/// The IANA-assigned port for DNS-over-HTTPS (it's just HTTPS).
pub const PORT: u16 = 443;
/// RFC 8484's own example path, and what every major public resolver
/// (Cloudflare, Google, Quad9) actually serves at.
pub const DEFAULT_PATH: &str = "/dns-query";

/// RFC 8484 §4.1 recommends ID 0 for DoH (HTTP already correlates
/// request and response, and it keeps messages cache-friendly).
const QUERY_ID: u16 = 0;

/// Selects the HTTP protocol version used for DNS-over-HTTPS requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HttpVersion {
    /// Prefer HTTP/2 with fallback to HTTP/1.1 if the server negotiates
    /// `http/1.1`.
    #[default]
    Auto,
    /// Use the built-in synchronous HTTP/1.1 client only.
    Http1,
    /// Use HTTP/2 only (ALPN `h2`).
    Http2,
    /// Use HTTP/3 over QUIC (ALPN `h3`).
    Http3,
}

/// Resolves `name`'s `A` records against `server` at `path` over DoH using
/// the OS native root certificate store.
///
/// # Errors
/// Returns [`ResolverError`] on setup, connection, HTTP, or DNS failures.
pub fn resolve_a(
    name: &str,
    server: &str,
    path: &str,
    timeout: Duration,
) -> Result<Vec<Ipv4Addr>, ResolverError> {
    resolve_a_at(name, server, None, PORT, path, timeout)
}

/// [`resolve_a`], but connects to `bootstrap` instead of asking the
/// system's DNS for `server`'s address. Only the TCP destination changes:
/// the certificate must still be valid for `server`.
///
/// # Errors
/// See [`resolve_a`].
pub fn resolve_a_via(
    name: &str,
    server: &str,
    bootstrap: IpAddr,
    path: &str,
    timeout: Duration,
) -> Result<Vec<Ipv4Addr>, ResolverError> {
    resolve_a_at(name, server, Some(bootstrap), PORT, path, timeout)
}

/// Resolves `name`'s `AAAA` records against `server` at `path` over DoH.
///
/// # Errors
/// Returns [`ResolverError`] on setup, connection, HTTP, or DNS failures.
pub fn resolve_aaaa(
    name: &str,
    server: &str,
    path: &str,
    timeout: Duration,
) -> Result<Vec<Ipv6Addr>, ResolverError> {
    resolve_records(
        name,
        Type::AAAA.0,
        server,
        None,
        path,
        HttpVersion::Auto,
        QueryOptions::default(),
        timeout,
    )?
    .extract_aaaa()
}

/// [`resolve_aaaa`], connecting to `bootstrap` while verifying `server`.
///
/// # Errors
/// See [`resolve_aaaa`].
pub fn resolve_aaaa_via(
    name: &str,
    server: &str,
    bootstrap: IpAddr,
    path: &str,
    timeout: Duration,
) -> Result<Vec<Ipv6Addr>, ResolverError> {
    resolve_records(
        name,
        Type::AAAA.0,
        server,
        Some(bootstrap),
        path,
        HttpVersion::Auto,
        QueryOptions::default(),
        timeout,
    )?
    .extract_aaaa()
}

/// Resolves both `A` and `AAAA` IP addresses for `name` over DoH.
///
/// # Errors
/// Returns [`ResolverError`] if both lookups fail.
pub fn resolve_ips(
    name: &str,
    server: &str,
    bootstrap: Option<IpAddr>,
    path: &str,
    http_version: HttpVersion,
    timeout: Duration,
) -> Result<Vec<IpAddr>, ResolverError> {
    let a = resolve_records(
        name,
        Type::A.0,
        server,
        bootstrap,
        path,
        http_version,
        QueryOptions::default(),
        timeout,
    )
    .and_then(|r| r.extract_ips());
    let aaaa = resolve_records(
        name,
        Type::AAAA.0,
        server,
        bootstrap,
        path,
        http_version,
        QueryOptions::default(),
        timeout,
    )
    .and_then(|r| r.extract_ips());
    merge_ip_results(a, aaaa)
}

/// Resolves arbitrary DNS record type `qtype` over DoH with configurable
/// [`HttpVersion`] and [`QueryOptions`].
///
/// # Errors
/// Returns [`ResolverError`] on setup, connection, HTTP, or DNS failures.
#[allow(clippy::too_many_arguments)]
pub fn resolve_records(
    name: &str,
    qtype: u16,
    server: &str,
    bootstrap: Option<IpAddr>,
    path: &str,
    http_version: HttpVersion,
    opts: QueryOptions,
    timeout: Duration,
) -> Result<DnsResponse, ResolverError> {
    resolve_records_with_policy(
        name,
        qtype,
        server,
        bootstrap,
        PORT,
        path,
        http_version,
        opts,
        &RootCertPolicy::default(),
        timeout,
    )
}

/// Resolves arbitrary DNS record type `qtype` over DoH with explicit `port`
/// and [`RootCertPolicy`].
///
/// # Errors
/// Returns [`ResolverError`] on setup, connection, HTTP, or DNS failures.
#[allow(clippy::too_many_arguments)]
pub fn resolve_records_with_policy(
    name: &str,
    qtype: u16,
    server: &str,
    bootstrap: Option<IpAddr>,
    port: u16,
    path: &str,
    http_version: HttpVersion,
    opts: QueryOptions,
    policy: &RootCertPolicy,
    timeout: Duration,
) -> Result<DnsResponse, ResolverError> {
    let query = message::build_query_with_options(name, QUERY_ID, qtype, opts)?;
    let body = match http_version {
        HttpVersion::Http1 => post_http1(server, bootstrap, port, path, &query, policy, timeout)?,
        HttpVersion::Http2 => http2::post_dns_message(
            server, bootstrap, port, path, &query, policy, false, timeout,
        )?,
        HttpVersion::Auto => {
            http2::post_dns_message(server, bootstrap, port, path, &query, policy, true, timeout)?
        }
        HttpVersion::Http3 => {
            http3::post_dns_message(server, bootstrap, port, path, &query, policy, timeout)?
        }
    };
    message::parse_dns_response(&body, QUERY_ID, name, qtype)
}

fn post_http1(
    server: &str,
    bootstrap: Option<IpAddr>,
    port: u16,
    path: &str,
    query: &[u8],
    policy: &RootCertPolicy,
    timeout: Duration,
) -> Result<Vec<u8>, ResolverError> {
    let mut stream =
        tls::connect_with_policy(policy, server, bootstrap, port, &[b"http/1.1"], timeout)?;
    http::write_post_request(&mut stream, server, path, query)?;
    http::read_response(&mut stream)
}

fn resolve_a_at(
    name: &str,
    server: &str,
    bootstrap: Option<IpAddr>,
    port: u16,
    path: &str,
    timeout: Duration,
) -> Result<Vec<Ipv4Addr>, ResolverError> {
    // Not HTTP/1.1 alone: Quad9 has stopped serving it.
    resolve_records_with_policy(
        name,
        Type::A.0,
        server,
        bootstrap,
        port,
        path,
        HttpVersion::Auto,
        QueryOptions::default(),
        &RootCertPolicy::default(),
        timeout,
    )?
    .extract_a()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bootstrap_address_is_used_and_the_server_name_is_kept() {
        let hello = tls::tests::client_hello_from(|port| {
            let result = resolve_a_at(
                "example.com",
                "resolver.test",
                Some(IpAddr::from([127, 0, 0, 1])),
                port,
                DEFAULT_PATH,
                Duration::from_secs(60),
            );
            assert!(matches!(result, Err(ResolverError::TlsIo(_))));
        });
        let name = b"resolver.test";
        assert!(hello.windows(name.len()).any(|bytes| bytes == name));
    }
}
