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
    let mut stream = tls::connect(server, PORT, &[], timeout)?;

    let query = message::build_query(name, 1)?;
    let len = u16::try_from(query.len()).map_err(|_| {
        ResolverError::DnsMessage("query too long to frame over TCP/TLS".to_string())
    })?;
    stream
        .write_all(&len.to_be_bytes())
        .map_err(ResolverError::TlsIo)?;
    stream.write_all(&query).map_err(ResolverError::TlsIo)?;

    let mut len_bytes = [0u8; 2];
    stream
        .read_exact(&mut len_bytes)
        .map_err(ResolverError::TlsIo)?;
    let response_len = usize::from(u16::from_be_bytes(len_bytes));

    let mut response = vec![0u8; response_len];
    stream
        .read_exact(&mut response)
        .map_err(ResolverError::TlsIo)?;

    message::parse_a_records(&response)
}
