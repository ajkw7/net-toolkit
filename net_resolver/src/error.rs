//! [`ResolverError`], this crate's single error type.

use thiserror::Error;

/// Errors from resolving a name over DoH or DoT.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ResolverError {
    /// `name` isn't a valid DNS name: a label over 62 bytes (one below
    /// RFC 1035's own 63-byte cap — the extra margin avoids a panic in
    /// the underlying DNS message builder, which can't actually handle
    /// a label at the RFC's own limit), or the whole name over 253
    /// bytes, which is as long as a name can get while its wire-format
    /// encoding still fits in the 255-octet limit RFC 1035 §4.1.4
    /// actually specifies.
    #[error("invalid DNS name {0:?}")]
    InvalidName(String),

    /// Configuring the TLS client (loading the root store, or
    /// installing the `ring` crypto provider) failed.
    #[error("TLS setup failed: {0}")]
    TlsSetup(String),

    /// The TLS handshake or a subsequent read/write on the connection failed.
    #[error("TLS I/O failed: {0}")]
    TlsIo(std::io::Error),

    /// Opening the underlying TCP connection failed.
    #[error("connecting to {0} failed: {1}")]
    Connect(String, std::io::Error),

    /// The server's HTTP response (DoH) didn't parse as a well-formed
    /// HTTP/1.1 response, or wasn't a `200 OK`.
    #[error("malformed or unsuccessful HTTP response: {0}")]
    Http(String),

    /// The DNS message returned by the server didn't parse (RFC 1035
    /// wire format).
    #[error("malformed DNS response: {0}")]
    DnsMessage(String),
}
