//! What DNS-over-QUIC and DNS-over-HTTP/3 share: opening the connection,
//! and [`Limited`], which bounds what an HTTP/3 peer can make `h3` buffer.

use crate::error::ResolverError;
use crate::{runtime, tls};
use bytes::Buf;
use h3::error::Code;
use h3::quic::{self, ConnectionErrorIncoming, StreamErrorIncoming, StreamId, WriteBuf};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Connection, Endpoint};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Instant;

/// Looks up `server` (unless `bootstrap` is given) and connects to the
/// first of its addresses that answers. The endpoint isn't returned: quinn
/// keeps it running by itself until the connection has been closed cleanly.
pub(crate) async fn connect(
    tls_cfg: Arc<rustls::ClientConfig>,
    server: &str,
    bootstrap: Option<IpAddr>,
    port: u16,
) -> Result<Connection, ResolverError> {
    let addrs = tls::lookup_addrs(server, bootstrap, port).await?;
    connect_to(tls_cfg, server, &addrs).await
}

async fn connect_to(
    tls_cfg: Arc<rustls::ClientConfig>,
    server: &str,
    addrs: &[SocketAddr],
) -> Result<Connection, ResolverError> {
    let quic_tls = QuicClientConfig::try_from(tls_cfg)
        .map_err(|e| ResolverError::TlsSetup(format!("invalid QUIC TLS config: {e}")))?;
    let client_cfg = ClientConfig::new(Arc::new(quic_tls));

    runtime::connect_any(addrs, |addr| {
        let client_cfg = client_cfg.clone();
        let server = server.to_string();
        async move {
            let local: IpAddr = if addr.is_ipv6() {
                Ipv6Addr::UNSPECIFIED.into()
            } else {
                Ipv4Addr::UNSPECIFIED.into()
            };
            let mut endpoint = Endpoint::client(SocketAddr::new(local, 0))
                .map_err(|e| format!("failed to bind QUIC endpoint: {e}"))?;
            endpoint.set_default_client_config(client_cfg);
            endpoint
                .connect(addr, &server)
                .map_err(|e| e.to_string())?
                .await
                .map_err(|e| e.to_string())
        }
    })
    .await
    .map_err(|e: Option<String>| {
        ResolverError::Quic(e.unwrap_or_else(|| "QUIC connect failed".to_string()))
    })
}

/// Most bytes accepted on all streams of one HTTP/3 connection. A response
/// body is at most 64 KiB; the rest is for headers and control streams.
const MAX_RECEIVED: usize = 256 * 1024;
/// Counted on top of each chunk's own length. A chunk keeps the packet it
/// came in alive, so one-byte chunks cost far more memory than one byte.
const CHUNK_OVERHEAD: usize = 64;

struct Limits {
    received: AtomicUsize,
    deadline: Option<Instant>,
}

/// Wraps the QUIC transport given to `h3`, refusing to read more than
/// [`MAX_RECEIVED`] bytes or past a deadline.
///
/// `h3` collects a whole frame of whatever length the peer declares before
/// looking at it, and does so without ever yielding while more data is
/// ready. Neither its own size settings nor a timer around the request get
/// a chance to run then, so the limit has to be where the data comes in.
pub(crate) struct Limited<T> {
    inner: T,
    limits: Arc<Limits>,
}

impl<T> Limited<T> {
    pub(crate) fn new(inner: T, deadline: Option<Instant>) -> Self {
        Self {
            inner,
            limits: Arc::new(Limits {
                received: AtomicUsize::new(0),
                deadline,
            }),
        }
    }

    fn wrap<U>(&self, inner: U) -> Limited<U> {
        Limited {
            inner,
            limits: Arc::clone(&self.limits),
        }
    }
}

impl<B: Buf, T: quic::Connection<B>> quic::Connection<B> for Limited<T> {
    type RecvStream = Limited<T::RecvStream>;
    type OpenStreams = Limited<T::OpenStreams>;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ConnectionErrorIncoming>> {
        self.inner
            .poll_accept_recv(cx)
            .map_ok(|stream| self.wrap(stream))
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, ConnectionErrorIncoming>> {
        self.inner
            .poll_accept_bidi(cx)
            .map_ok(|stream| self.wrap(stream))
    }

    fn opener(&self) -> Self::OpenStreams {
        self.wrap(self.inner.opener())
    }
}

impl<B: Buf, T: quic::OpenStreams<B>> quic::OpenStreams<B> for Limited<T> {
    type BidiStream = Limited<T::BidiStream>;
    type SendStream = T::SendStream;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        self.inner
            .poll_open_bidi(cx)
            .map_ok(|stream| self.wrap(stream))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        self.inner.poll_open_send(cx)
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.inner.close(code, reason);
    }
}

impl<T: quic::RecvStream> quic::RecvStream for Limited<T> {
    type Buf = T::Buf;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        if self.limits.deadline.is_some_and(|d| Instant::now() >= d) {
            return Poll::Ready(Err(StreamErrorIncoming::Unknown(
                "deadline elapsed while receiving".into(),
            )));
        }
        let result = self.inner.poll_data(cx);
        if let Poll::Ready(Ok(Some(chunk))) = &result {
            let cost = chunk.remaining().saturating_add(CHUNK_OVERHEAD);
            let before = self.limits.received.fetch_add(cost, Ordering::Relaxed);
            if before.saturating_add(cost) > MAX_RECEIVED {
                return Poll::Ready(Err(StreamErrorIncoming::Unknown(
                    format!("server sent more than {MAX_RECEIVED} bytes").into(),
                )));
            }
        }
        result
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.inner.stop_sending(error_code);
    }

    fn recv_id(&self) -> StreamId {
        self.inner.recv_id()
    }
}

impl<B: Buf, T: quic::SendStream<B>> quic::SendStream<B> for Limited<T> {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.inner.poll_ready(cx)
    }

    fn send_data<D: Into<WriteBuf<B>>>(&mut self, data: D) -> Result<(), StreamErrorIncoming> {
        self.inner.send_data(data)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.inner.poll_finish(cx)
    }

    fn reset(&mut self, reset_code: u64) {
        self.inner.reset(reset_code);
    }

    fn send_id(&self) -> StreamId {
        self.inner.send_id()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use quinn::crypto::rustls::QuicServerConfig;
    use std::future::Future;
    use std::time::Duration;

    /// Starts a loopback QUIC server that runs `serve` for each connection,
    /// and returns its port.
    pub(crate) fn spawn_server<Fut>(
        alpn: &[u8],
        serve: impl Fn(Connection) -> Fut + Send + 'static,
    ) -> u16
    where
        Fut: Future<Output = ()> + Send + 'static,
    {
        let tls = tls::tests::test_server_config(&[alpn]);
        let crypto = QuicServerConfig::try_from(tls).unwrap();
        let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let endpoint =
                    Endpoint::server(config, SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
                tx.send(endpoint.local_addr().unwrap().port()).unwrap();
                while let Some(incoming) = endpoint.accept().await {
                    if let Ok(conn) = incoming.await {
                        tokio::spawn(serve(conn));
                    }
                }
            });
        });
        rx.recv().unwrap()
    }

    #[test]
    fn a_silent_first_address_does_not_use_up_the_deadline() {
        // Bound but never read from: packets vanish, like at a dead host.
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = spawn_server(b"doq", |conn| async move {
            conn.closed().await;
        });
        let addrs = [
            silent.local_addr().unwrap(),
            SocketAddr::from(([127, 0, 0, 1], port)),
        ];
        let cfg = tls::build_client_config(&tls::tests::test_root_policy(), &[b"doq"]).unwrap();
        let conn = runtime::block_on(async move {
            tokio::time::timeout(
                Duration::from_secs(5),
                connect_to(cfg, "resolver.test", &addrs),
            )
            .await
            .map_err(|_| ResolverError::Quic("timed out".to_string()))?
        })
        .unwrap();
        assert_eq!(conn.remote_address().port(), port);
    }
}
