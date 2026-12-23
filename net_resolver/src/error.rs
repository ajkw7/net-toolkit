//! [`ResolverError`], this crate's single error type.

use thiserror::Error;

/// Errors from resolving a name over DoH, DoT, or DoQ.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ResolverError {
    /// `name` isn't a valid DNS name (RFC 1035 label/length rules).
    #[error("invalid DNS name {0:?}")]
    InvalidName(String),

    /// Configuring the TLS client (loading the root store, or
    /// installing the `ring` crypto provider) failed.
    #[error("TLS setup failed: {0}")]
    TlsSetup(String),

    /// The TLS handshake or a subsequent read/write on the connection failed.
    #[error("TLS I/O failed: {0}")]
    TlsIo(std::io::Error),

    /// Opening the underlying TCP or UDP connection failed.
    #[error("connecting to {0} failed: {1}")]
    Connect(String, std::io::Error),

    /// A QUIC transport or HTTP/3 framing error occurred (DoQ / DoH3).
    #[error("QUIC error: {0}")]
    Quic(String),

    /// The server's HTTP response (DoH) didn't parse as a well-formed
    /// HTTP response, or wasn't a `200 OK`.
    #[error("malformed or unsuccessful HTTP response: {0}")]
    Http(String),

    /// The DNS message returned by the server didn't parse (RFC 1035
    /// wire format) or failed validation checks.
    #[error("malformed DNS response: {0}")]
    DnsMessage(String),

    /// The DNS server returned an error response code such as `SERVFAIL`,
    /// `REFUSED`, `FORMERR`, or `NOTIMP`.
    #[error("DNS server returned error {0}")]
    DnsRcode(net_dns::ResponseCode),

    /// DNSSEC cryptographic validation failed.
    #[error("DNSSEC validation failed: {0}")]
    DnssecFailed(String),
}
