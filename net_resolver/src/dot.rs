//! DNS-over-TLS (RFC 7858): a plain DNS query/response, each framed
//! with the same 2-byte big-endian length prefix RFC 1035 §4.2.2
//! already specifies for DNS-over-TCP — DoT's only difference from
//! bare TCP DNS is that the connection itself is TLS.

use crate::doq::merge_ip_results;
use crate::error::ResolverError;
use crate::message::{self, DnsResponse, QueryOptions};
use crate::tls::{self, RootCertPolicy};
use net_dns::Type;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

/// The IANA-assigned port for DNS-over-TLS.
pub const PORT: u16 = 853;

/// Resolves `name`'s `A` records against `server` over DNS-over-TLS.
///
/// # Errors
/// Returns [`ResolverError`] on setup, connection, I/O, or DNS failures.
pub fn resolve_a(
    name: &str,
    server: &str,
    timeout: Duration,
) -> Result<Vec<Ipv4Addr>, ResolverError> {
    resolve_a_at(name, server, None, PORT, timeout)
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
    timeout: Duration,
) -> Result<Vec<Ipv4Addr>, ResolverError> {
    resolve_a_at(name, server, Some(bootstrap), PORT, timeout)
}

/// Resolves `name`'s `AAAA` records against `server` over DNS-over-TLS.
///
/// # Errors
/// Returns [`ResolverError`] on setup, connection, I/O, or DNS failures.
pub fn resolve_aaaa(
    name: &str,
    server: &str,
    timeout: Duration,
) -> Result<Vec<Ipv6Addr>, ResolverError> {
    resolve_records(
        name,
        Type::AAAA.0,
        server,
        None,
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
    timeout: Duration,
) -> Result<Vec<Ipv6Addr>, ResolverError> {
    resolve_records(
        name,
        Type::AAAA.0,
        server,
        Some(bootstrap),
        QueryOptions::default(),
        timeout,
    )?
    .extract_aaaa()
}

/// Resolves both `A` and `AAAA` IP addresses for `name` over DoT.
///
/// # Errors
/// Returns [`ResolverError`] if both lookups fail.
pub fn resolve_ips(
    name: &str,
    server: &str,
    bootstrap: Option<IpAddr>,
    timeout: Duration,
) -> Result<Vec<IpAddr>, ResolverError> {
    let a = resolve_records(
        name,
        Type::A.0,
        server,
        bootstrap,
        QueryOptions::default(),
        timeout,
    )
    .and_then(|r| r.extract_ips());
    let aaaa = resolve_records(
        name,
        Type::AAAA.0,
        server,
        bootstrap,
        QueryOptions::default(),
        timeout,
    )
    .and_then(|r| r.extract_ips());
    merge_ip_results(a, aaaa)
}

/// Resolves arbitrary DNS record type `qtype` over DoT.
///
/// # Errors
/// Returns [`ResolverError`] on setup, connection, I/O, or DNS failures.
pub fn resolve_records(
    name: &str,
    qtype: u16,
    server: &str,
    bootstrap: Option<IpAddr>,
    opts: QueryOptions,
    timeout: Duration,
) -> Result<DnsResponse, ResolverError> {
    resolve_records_with_policy(
        name,
        qtype,
        server,
        bootstrap,
        PORT,
        opts,
        &RootCertPolicy::default(),
        timeout,
    )
}

/// Resolves arbitrary DNS record type `qtype` over DoT with explicit `port`
/// and [`RootCertPolicy`].
///
/// # Errors
/// Returns [`ResolverError`] on setup, connection, I/O, or DNS failures.
#[allow(clippy::too_many_arguments)]
pub fn resolve_records_with_policy(
    name: &str,
    qtype: u16,
    server: &str,
    bootstrap: Option<IpAddr>,
    port: u16,
    opts: QueryOptions,
    policy: &RootCertPolicy,
    timeout: Duration,
) -> Result<DnsResponse, ResolverError> {
    let id = random_id();
    let query = message::build_query_with_options(name, id, qtype, opts)?;
    let response = exchange_dot_wire(server, bootstrap, port, &query, policy, timeout)?;
    message::parse_dns_response(&response, id, name, qtype)
}

fn resolve_a_at(
    name: &str,
    server: &str,
    bootstrap: Option<IpAddr>,
    port: u16,
    timeout: Duration,
) -> Result<Vec<Ipv4Addr>, ResolverError> {
    let id = random_id();
    let query = message::build_query(name, id)?;
    let response = exchange_dot_wire(
        server,
        bootstrap,
        port,
        &query,
        &RootCertPolicy::default(),
        timeout,
    )?;
    message::parse_response(&response, id, name)
}

fn exchange_dot_wire(
    server: &str,
    bootstrap: Option<IpAddr>,
    port: u16,
    query: &[u8],
    policy: &RootCertPolicy,
    timeout: Duration,
) -> Result<Vec<u8>, ResolverError> {
    let len = u16::try_from(query.len()).map_err(|_| {
        ResolverError::DnsMessage("query too long to frame over TCP/TLS".to_string())
    })?;
    let mut stream = tls::connect_with_policy(policy, server, bootstrap, port, &[], timeout)?;

    // RFC 7766 §8: send the two-octet length prefix and DNS message in a single write.
    let mut framed = Vec::with_capacity(2 + query.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(query);
    stream.write_all(&framed).map_err(ResolverError::TlsIo)?;

    let mut len_bytes = [0u8; 2];
    stream
        .read_exact(&mut len_bytes)
        .map_err(ResolverError::TlsIo)?;
    let response_len = usize::from(u16::from_be_bytes(len_bytes));

    let mut response = vec![0u8; response_len];
    stream
        .read_exact(&mut response)
        .map_err(ResolverError::TlsIo)?;
    Ok(response)
}

/// Per-query transaction ID, so a response can be matched to its query
/// (RFC 7858 §3.3 allows pipelining/out-of-order responses).
fn random_id() -> u16 {
    use std::hash::{BuildHasher, RandomState};
    u16::try_from(RandomState::new().hash_one(std::time::SystemTime::now()) & 0xFFFF).unwrap_or(1)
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
                Duration::from_secs(60),
            );
            assert!(matches!(result, Err(ResolverError::TlsIo(_))));
        });
        let name = b"resolver.test";
        assert!(hello.windows(name.len()).any(|bytes| bytes == name));
    }
}
