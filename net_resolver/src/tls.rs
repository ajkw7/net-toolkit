//! The TLS configuration and connection helpers shared by DoH, DoT, DoQ,
//! and HTTP/3. Uses `rustls` with the `ring` crypto provider and loads
//! root certificates according to [`RootCertPolicy`] (defaulting to the
//! operating system's native trust store via `rustls-native-certs`).

use crate::error::ResolverError;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

/// Selects which root CA certificates are trusted when verifying server
/// TLS certificates.
#[derive(Debug, Clone, Default)]
pub enum RootCertPolicy {
    /// Trust only the operating system's native certificate store (cached
    /// after the first load).
    #[default]
    Native,
    /// Trust the OS native store, falling back to the bundled Mozilla
    /// `webpki-roots` store if the OS store yields zero valid roots.
    #[cfg(feature = "webpki-roots")]
    NativeWithWebpkiFallback,
    /// Trust only the bundled Mozilla `webpki-roots` store.
    #[cfg(feature = "webpki-roots")]
    Webpki,
    /// Trust a caller-supplied [`RootCertStore`] (useful for pinning or
    /// offline tests).
    Custom(Arc<RootCertStore>),
}

static NATIVE_ROOTS_CACHE: OnceLock<Arc<RootCertStore>> = OnceLock::new();

/// Loads a [`RootCertStore`] according to `policy`.
///
/// For [`RootCertPolicy::Native`], the loaded store is cached in a
/// `OnceLock` once at least one valid certificate is found.
///
/// # Errors
/// Returns [`ResolverError::TlsSetup`] if no valid root certificates can
/// be loaded.
pub fn load_root_store(policy: &RootCertPolicy) -> Result<Arc<RootCertStore>, ResolverError> {
    match policy {
        RootCertPolicy::Native => load_native_root_store(),
        #[cfg(feature = "webpki-roots")]
        RootCertPolicy::NativeWithWebpkiFallback => match load_native_root_store() {
            Ok(store) => Ok(store),
            Err(_) => Ok(Arc::new(webpki_root_store())),
        },
        #[cfg(feature = "webpki-roots")]
        RootCertPolicy::Webpki => Ok(Arc::new(webpki_root_store())),
        RootCertPolicy::Custom(store) => Ok(Arc::clone(store)),
    }
}

fn load_native_root_store() -> Result<Arc<RootCertStore>, ResolverError> {
    if let Some(cached) = NATIVE_ROOTS_CACHE.get() {
        return Ok(Arc::clone(cached));
    }

    let result = rustls_native_certs::load_native_certs();
    let mut store = RootCertStore::empty();
    let mut added: usize = 0;
    for cert in result.certs {
        if store.add(cert).is_ok() {
            added = added.saturating_add(1);
        }
    }

    if added == 0 {
        let details = if result.errors.is_empty() {
            "no certificates found".to_string()
        } else {
            result
                .errors
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ")
        };
        return Err(ResolverError::TlsSetup(format!(
            "OS native root certificate store yielded 0 valid certificates ({details}); \
             enable the `webpki-roots` Cargo feature or supply RootCertPolicy::Custom"
        )));
    }

    let arc = Arc::new(store);
    let _ = NATIVE_ROOTS_CACHE.set(Arc::clone(&arc));
    Ok(NATIVE_ROOTS_CACHE.get().map_or(arc, Arc::clone))
}

#[cfg(feature = "webpki-roots")]
fn webpki_root_store() -> RootCertStore {
    RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    }
}

/// Builds a `rustls` [`ClientConfig`] using the `ring` crypto provider,
/// `policy` root certificates, and the given `alpn_protocols`.
///
/// Shared across sync TLS (DoH/1.1, DoT), async `tokio-rustls` (DoH/2),
/// and `quinn` (DoQ, DoH/3).
///
/// # Errors
/// Returns [`ResolverError::TlsSetup`] if loading root certificates or
/// constructing the TLS config fails.
pub fn build_client_config(
    policy: &RootCertPolicy,
    alpn_protocols: &[&[u8]],
) -> Result<Arc<ClientConfig>, ResolverError> {
    let root_store = load_root_store(policy)?;
    build_client_config_with_store(root_store, alpn_protocols)
}

/// Builds a `rustls` [`ClientConfig`] from an already-loaded
/// [`RootCertStore`].
///
/// # Errors
/// Returns [`ResolverError::TlsSetup`] if constructing the TLS config
/// fails.
pub fn build_client_config_with_store(
    root_store: Arc<RootCertStore>,
    alpn_protocols: &[&[u8]],
) -> Result<Arc<ClientConfig>, ResolverError> {
    // Deprecated only because it has no post-quantum key exchange; the
    // alternative, aws-lc-rs, needs a C toolchain to build.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ResolverError::TlsSetup(e.to_string()))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    config.alpn_protocols = alpn_protocols.iter().map(|p| p.to_vec()).collect();
    Ok(Arc::new(config))
}

/// A `TcpStream` wrapper that enforces an overall `deadline` across every
/// `read` and `write` call so slow-drip peers cannot extend timeouts per-syscall.
pub struct DeadlineTcpStream {
    inner: TcpStream,
    deadline: Option<Instant>,
}

impl DeadlineTcpStream {
    pub(crate) fn new(inner: TcpStream, deadline: Option<Instant>) -> Self {
        Self { inner, deadline }
    }

    /// Clamps a positive remaining duration to >= 1ms so Windows/Unix
    /// `SO_RCVTIMEO`/`SO_SNDTIMEO` truncation never yields 0 (infinite block).
    pub(crate) fn socket_timeout(rem: Duration) -> Duration {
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
/// protocol-level reads/writes.
pub type TlsStream = StreamOwned<ClientConnection, DeadlineTcpStream>;

/// Connects to `host:port` over TCP and starts a TLS handshake using
/// [`RootCertPolicy::default`] (the OS native root store).
///
/// # Errors
/// Returns [`ResolverError::TlsSetup`], [`ResolverError::Connect`], or
/// [`ResolverError::TlsIo`] on failure.
pub fn connect(
    host: &str,
    bootstrap: Option<IpAddr>,
    port: u16,
    alpn_protocols: &[&[u8]],
    timeout: Duration,
) -> Result<TlsStream, ResolverError> {
    connect_with_policy(
        &RootCertPolicy::default(),
        host,
        bootstrap,
        port,
        alpn_protocols,
        timeout,
    )
}

/// Connects to `host:port` over TCP and starts a TLS handshake using
/// `policy` to select trusted root certificates.
///
/// # Errors
/// Returns [`ResolverError::TlsSetup`], [`ResolverError::Connect`], or
/// [`ResolverError::TlsIo`] on failure.
pub fn connect_with_policy(
    policy: &RootCertPolicy,
    host: &str,
    bootstrap: Option<IpAddr>,
    port: u16,
    alpn_protocols: &[&[u8]],
    timeout: Duration,
) -> Result<TlsStream, ResolverError> {
    let config = build_client_config(policy, alpn_protocols)?;
    connect_with_config(config, host, bootstrap, port, timeout)
}

#[cfg(test)]
pub(crate) fn connect_trusting(
    root_store: RootCertStore,
    host: &str,
    bootstrap: Option<IpAddr>,
    port: u16,
    alpn_protocols: &[&[u8]],
    timeout: Duration,
) -> Result<TlsStream, ResolverError> {
    let config = build_client_config_with_store(Arc::new(root_store), alpn_protocols)?;
    connect_with_config(config, host, bootstrap, port, timeout)
}

fn connect_with_config(
    config: Arc<ClientConfig>,
    host: &str,
    bootstrap: Option<IpAddr>,
    port: u16,
    timeout: Duration,
) -> Result<TlsStream, ResolverError> {
    if timeout.is_zero() {
        return Err(ResolverError::Connect(
            format!("{host}:{port}"),
            io::Error::new(io::ErrorKind::InvalidInput, "timeout must be non-zero"),
        ));
    }

    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| ResolverError::TlsSetup(e.to_string()))?;
    let conn = ClientConnection::new(config, server_name)
        .map_err(|e| ResolverError::TlsSetup(e.to_string()))?;

    let deadline = Instant::now().checked_add(timeout);
    let tcp = open_tcp_with_deadline(host, bootstrap, port, deadline)?;
    apply_io_deadline(&tcp, host, port, deadline)?;

    Ok(StreamOwned::new(
        conn,
        DeadlineTcpStream::new(tcp, deadline),
    ))
}

fn open_tcp_with_deadline(
    host: &str,
    bootstrap: Option<IpAddr>,
    port: u16,
    deadline: Option<Instant>,
) -> Result<TcpStream, ResolverError> {
    let addrs: Vec<_> = match bootstrap {
        Some(ip) => vec![SocketAddr::new(ip, port)],
        None => lookup_with_deadline(host, port, deadline)
            .map_err(|e| ResolverError::Connect(format!("{host}:{port}"), e))?,
    };
    if addrs.is_empty() {
        return Err(ResolverError::Connect(
            format!("{host}:{port}"),
            io::Error::new(io::ErrorKind::AddrNotAvailable, "no resolved addresses"),
        ));
    }

    let mut last_err = None;
    let mut addrs_left = u32::try_from(addrs.len()).unwrap_or(u32::MAX);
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
        // An equal share each, so a dead address leaves time for the rest.
        let share = remaining / addrs_left.max(1);
        addrs_left = addrs_left.saturating_sub(1);
        match TcpStream::connect_timeout(&addr, DeadlineTcpStream::socket_timeout(share)) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }

    Err(ResolverError::Connect(
        format!("{host}:{port}"),
        last_err.unwrap_or_else(|| io::Error::other("connect failed")),
    ))
}

fn apply_io_deadline(
    tcp: &TcpStream,
    host: &str,
    port: u16,
    deadline: Option<Instant>,
) -> Result<(), ResolverError> {
    let Some(dl) = deadline else {
        return Ok(());
    };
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
        .map_err(|e| ResolverError::Connect(format!("{host}:{port}"), e))
}

/// Looks up `host`, giving up at `deadline`. The system's resolver can't be
/// interrupted, so it runs on a thread that is left behind if it's late.
fn lookup_with_deadline(
    host: &str,
    port: u16,
    deadline: Option<Instant>,
) -> io::Result<Vec<SocketAddr>> {
    let Some(deadline) = deadline else {
        return Ok((host, port).to_socket_addrs()?.collect());
    };
    let (tx, rx) = std::sync::mpsc::channel();
    let owned = host.to_string();
    std::thread::Builder::new().spawn(move || {
        let result = (owned.as_str(), port).to_socket_addrs();
        let _ = tx.send(result.map(Iterator::collect));
    })?;
    rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .unwrap_or_else(|_| {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "looking up the server's address timed out",
            ))
        })
}

/// Resolves `(host, port)` to candidate [`SocketAddr`] values, using
/// `bootstrap` directly if provided.
pub(crate) async fn lookup_addrs(
    host: &str,
    bootstrap: Option<IpAddr>,
    port: u16,
) -> Result<Vec<SocketAddr>, ResolverError> {
    let addrs: Vec<_> = match bootstrap {
        Some(ip) => vec![SocketAddr::new(ip, port)],
        None => tokio::net::lookup_host((host, port))
            .await
            .map_err(|e| ResolverError::Connect(format!("{host}:{port}"), e))?
            .collect(),
    };
    if addrs.is_empty() {
        return Err(ResolverError::Connect(
            format!("{host}:{port}"),
            io::Error::new(io::ErrorKind::AddrNotAvailable, "no resolved addresses"),
        ));
    }
    Ok(addrs)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
    use rustls::{CertificateError, ServerConfig, ServerConnection};
    use std::net::TcpListener;

    const LONG: Duration = Duration::from_secs(60);
    const LOOPBACK: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

    /// Loads the embedded self-signed test certificate and PKCS#8 key for
    /// `resolver.test`.
    pub(crate) fn test_cert_and_key() -> (CertificateDer<'static>, PrivatePkcs8KeyDer<'static>) {
        let cert = CertificateDer::from(&include_bytes!("testdata/resolver.test.cert.der")[..]);
        let key = PrivatePkcs8KeyDer::from(&include_bytes!("testdata/resolver.test.key.der")[..]);
        (cert, key)
    }

    /// Returns a [`RootCertPolicy::Custom`] trusting only the embedded
    /// `resolver.test` certificate.
    pub(crate) fn test_root_policy() -> RootCertPolicy {
        let (cert, _) = test_cert_and_key();
        let mut roots = RootCertStore::empty();
        roots.add(cert).unwrap();
        RootCertPolicy::Custom(Arc::new(roots))
    }

    /// Builds a `ServerConfig` using the embedded `resolver.test` cert/key
    /// and the requested ALPN list.
    pub(crate) fn test_server_config(alpn: &[&[u8]]) -> Arc<ServerConfig> {
        let (cert, key) = test_cert_and_key();
        #[allow(deprecated)] // see `build_client_config_with_store`
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key.into())
            .unwrap();
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        Arc::new(config)
    }

    /// Runs `client` with the port of a loopback listener, which reads one
    /// TLS record and hangs up. Returns that record: the ClientHello.
    pub(crate) fn client_hello_from(client: impl FnOnce(u16)) -> Vec<u8> {
        let listener = TcpListener::bind((LOOPBACK, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut header = [0u8; 5];
            conn.read_exact(&mut header).unwrap();
            let len = usize::from(u16::from_be_bytes([
                *header.get(3).unwrap_or(&0),
                *header.get(4).unwrap_or(&0),
            ]));
            let mut record = vec![0u8; len];
            conn.read_exact(&mut record).unwrap();
            record
        });
        client(port);
        server.join().unwrap()
    }

    fn handshake(host: &str) -> (Result<(), ResolverError>, Option<String>) {
        let (cert, _) = test_cert_and_key();
        let mut roots = RootCertStore::empty();
        roots.add(cert).unwrap();
        let config = test_server_config(&[]);

        let listener = TcpListener::bind((LOOPBACK, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            let mut tls = ServerConnection::new(config).unwrap();
            while tls.is_handshaking() && tls.complete_io(&mut tcp).is_ok() {}
            let _ = tls.writer().write_all(b"!");
            let _ = tls.complete_io(&mut tcp);
            tls.server_name().map(str::to_string)
        });

        let result = connect_trusting(roots, host, Some(LOOPBACK), port, &[], LONG).and_then(
            |mut stream| {
                stream
                    .read_exact(&mut [0u8; 1])
                    .map_err(ResolverError::TlsIo)
            },
        );
        (result, server.join().unwrap())
    }

    #[test]
    fn a_bootstrap_address_does_not_replace_the_verified_name() {
        let (result, asked_for) = handshake("resolver.test");
        result.unwrap();
        assert_eq!(asked_for.as_deref(), Some("resolver.test"));

        let (result, _) = handshake("other.test");
        let Err(ResolverError::TlsIo(err)) = result else {
            unreachable!("a certificate for another name was accepted");
        };
        let tls_error = err
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<rustls::Error>());
        assert!(
            matches!(
                tls_error,
                Some(rustls::Error::InvalidCertificate(
                    CertificateError::NotValidForName
                        | CertificateError::NotValidForNameContext { .. }
                ))
            ),
            "{err:?}"
        );
    }

    #[test]
    fn custom_root_policy_returns_supplied_store() {
        let policy = test_root_policy();
        let store = load_root_store(&policy).unwrap();
        assert_eq!(store.len(), 1);
    }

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
