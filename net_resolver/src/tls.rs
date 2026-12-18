//! The TLS connection [`crate::doh`] and [`crate::dot`] both build on:
//! a real TCP connection, a real TLS 1.2/1.3 handshake via `rustls`
//! (the `ring` crypto provider — see the crate docs for why not the
//! default `aws-lc-rs`), verified against the Mozilla root store
//! `webpki-roots` bundles in.

use crate::error::ResolverError;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A `TcpStream` wrapper that enforces an overall `deadline` across every
/// `read` and `write` call so slow-drip peers cannot extend timeouts per-syscall.
pub struct DeadlineTcpStream {
    inner: TcpStream,
    deadline: Option<Instant>,
}

impl DeadlineTcpStream {
    /// Clamps a positive remaining duration to >= 1ms so Windows/Unix
    /// `SO_RCVTIMEO`/`SO_SNDTIMEO` truncation never yields 0 (infinite block).
    fn socket_timeout(rem: Duration) -> Duration {
        rem.max(Duration::from_millis(1))
    }

    fn remaining_or_timeout(&self) -> io::Result<Option<Duration>> {
        let Some(dl) = self.deadline else {
            return Ok(None);
        };
        let Some(rem) = dl.checked_duration_since(Instant::now()) else {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "overall request deadline elapsed",
            ));
        };
        if rem.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "overall request deadline elapsed",
            ));
        }
        Ok(Some(rem))
    }
}

impl Read for DeadlineTcpStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(rem) = self.remaining_or_timeout()? {
            self.inner
                .set_read_timeout(Some(Self::socket_timeout(rem)))?;
        }
        self.inner.read(buf)
    }
}

impl Write for DeadlineTcpStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(rem) = self.remaining_or_timeout()? {
            self.inner
                .set_write_timeout(Some(Self::socket_timeout(rem)))?;
        }
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// A completed TLS connection, ready for the caller's own
/// protocol-level reads/writes (`Read`/`Write` are implemented on
/// [`rustls::StreamOwned`] directly).
pub type TlsStream = StreamOwned<ClientConnection, DeadlineTcpStream>;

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
    if timeout.is_zero() {
        return Err(ResolverError::Connect(
            format!("{host}:{port}"),
            io::Error::new(io::ErrorKind::InvalidInput, "timeout must be non-zero"),
        ));
    }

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

    let deadline = Instant::now().checked_add(timeout);
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|e| ResolverError::Connect(format!("{host}:{port}"), e))?
        .collect();
    if addrs.is_empty() {
        return Err(ResolverError::Connect(
            format!("{host}:{port}"),
            io::Error::new(io::ErrorKind::AddrNotAvailable, "no resolved addresses"),
        ));
    }

    let mut last_err = None;
    let mut connected = None;
    for addr in addrs {
        let remaining = match deadline {
            Some(dl) => match dl.checked_duration_since(Instant::now()) {
                Some(r) if !r.is_zero() => r,
                _ => {
                    return Err(ResolverError::Connect(
                        format!("{host}:{port}"),
                        io::Error::new(io::ErrorKind::TimedOut, "connect timeout elapsed"),
                    ));
                }
            },
            None => Duration::from_secs(3600),
        };
        match TcpStream::connect_timeout(&addr, remaining) {
            Ok(stream) => {
                connected = Some(stream);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }

    let tcp = match connected {
        Some(s) => s,
        None => {
            return Err(ResolverError::Connect(
                format!("{host}:{port}"),
                last_err.unwrap_or_else(|| io::Error::other("connect failed")),
            ));
        }
    };

    if let Some(dl) = deadline {
        let Some(io_timeout) = dl
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
        else {
            return Err(ResolverError::Connect(
                format!("{host}:{port}"),
                io::Error::new(io::ErrorKind::TimedOut, "connect deadline elapsed"),
            ));
        };
        let io_timeout = DeadlineTcpStream::socket_timeout(io_timeout);
        tcp.set_read_timeout(Some(io_timeout))
            .map_err(|e| ResolverError::Connect(format!("{host}:{port}"), e))?;
        tcp.set_write_timeout(Some(io_timeout))
            .map_err(|e| ResolverError::Connect(format!("{host}:{port}"), e))?;
    }

    Ok(StreamOwned::new(
        conn,
        DeadlineTcpStream {
            inner: tcp,
            deadline,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn deadline_stream_sub_millisecond_timeout_does_not_block_forever() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let _accept_thread = std::thread::spawn(move || {
            let _conn = listener.accept();
            std::thread::sleep(Duration::from_millis(200));
        });

        let stream = TcpStream::connect(addr).unwrap();
        let mut deadline_stream = DeadlineTcpStream {
            inner: stream,
            deadline: Some(Instant::now() + Duration::from_micros(100)),
        };
        let mut buf = [0u8; 16];
        let start = Instant::now();
        let err = deadline_stream.read(&mut buf).unwrap_err();
        assert!(matches!(
            err.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        assert!(start.elapsed() < Duration::from_secs(1));
    }
}
