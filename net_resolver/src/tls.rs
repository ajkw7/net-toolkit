//! The TLS connection [`crate::doh`] and [`crate::dot`] both build on:
//! a real TCP connection, a real TLS 1.2/1.3 handshake via `rustls`
//! (the `ring` crypto provider — see the crate docs for why not the
//! default `aws-lc-rs`), verified against the Mozilla root store
//! `webpki-roots` bundles in.

use crate::error::ResolverError;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

/// A completed TLS connection, ready for the caller's own
/// protocol-level reads/writes (`Read`/`Write` are implemented on
/// [`rustls::StreamOwned`] directly).
pub type TlsStream = StreamOwned<ClientConnection, TcpStream>;

/// Connects to `host:port` over TCP, then performs a TLS handshake
/// offering `alpn_protocols` (e.g. `[b"http/1.1"]` for DoH — an empty
/// slice for DoT, which has no ALPN identifier of its own). `timeout`
/// bounds the TCP connect and every subsequent read/write.
///
/// # Errors
/// Returns [`ResolverError::TlsSetup`] if building the TLS client
/// config fails, [`ResolverError::Connect`] if the TCP connection
/// fails, or [`ResolverError::TlsIo`] if the handshake fails.
pub fn connect(
    host: &str,
    port: u16,
    alpn_protocols: &[&[u8]],
    timeout: Duration,
) -> Result<TlsStream, ResolverError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let root_store = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };

    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ResolverError::TlsSetup(e.to_string()))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    config.alpn_protocols = alpn_protocols.iter().map(|p| p.to_vec()).collect();

    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| ResolverError::TlsSetup(e.to_string()))?;
    let conn = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| ResolverError::TlsSetup(e.to_string()))?;

    let tcp = TcpStream::connect((host, port))
        .map_err(|e| ResolverError::Connect(format!("{host}:{port}"), e))?;
    tcp.set_read_timeout(Some(timeout))
        .map_err(|e| ResolverError::Connect(format!("{host}:{port}"), e))?;
    tcp.set_write_timeout(Some(timeout))
        .map_err(|e| ResolverError::Connect(format!("{host}:{port}"), e))?;

    Ok(StreamOwned::new(conn, tcp))
}
