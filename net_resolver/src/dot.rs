//! DNS-over-TLS (RFC 7858): a plain DNS query/response, each framed
//! with the same 2-byte big-endian length prefix RFC 1035 §4.2.2
//! already specifies for DNS-over-TCP — DoT's only difference from
//! bare TCP DNS is that the connection itself is TLS.

use crate::error::ResolverError;
use crate::{message, tls};
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::time::Duration;

/// The IANA-assigned port for DNS-over-TLS.
pub const PORT: u16 = 853;

/// Resolves `name`'s `A` records against `server` (a TLS-terminating
/// DoT resolver's hostname — used both to connect and to verify its
/// certificate) over DNS-over-TLS.
///
/// # Errors
/// Returns [`ResolverError::TlsSetup`]/[`ResolverError::Connect`] for
/// TLS/connection setup failures, [`ResolverError::TlsIo`] if a
/// read/write on the established connection fails, or
/// [`ResolverError::DnsMessage`] if the response doesn't parse as a
/// well-formed DNS message.
pub fn resolve_a(
    name: &str,
    server: &str,
    timeout: Duration,
) -> Result<Vec<Ipv4Addr>, ResolverError> {
    let id = random_id();
    let query = message::build_query(name, id)?;
    let len = u16::try_from(query.len()).map_err(|_| {
        ResolverError::DnsMessage("query too long to frame over TCP/TLS".to_string())
    })?;

    let mut stream = tls::connect(server, PORT, &[], timeout)?;

    // RFC 7766 §8: send the two-octet length prefix and DNS message in a single write.
    let mut framed = Vec::with_capacity(2 + query.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(&query);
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

    message::parse_response(&response, id, name)
}

/// Per-query transaction ID, so a response can be matched to its query
/// (RFC 7858 §3.3 allows pipelining/out-of-order responses).
fn random_id() -> u16 {
    use std::hash::{BuildHasher, RandomState};
    // `RandomState` is seeded from the OS RNG; avoids a new dependency.
    u16::try_from(RandomState::new().hash_one(std::time::SystemTime::now()) & 0xFFFF).unwrap_or(1)
}
