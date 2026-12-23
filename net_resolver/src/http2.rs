//! DNS-over-HTTPS over HTTP/2 (RFC 8484 / RFC 9113) via `tokio-rustls` and
//! `h2`, with automatic fallback to HTTP/1.1 if the server negotiates
//! `http/1.1` via ALPN.

use crate::error::ResolverError;
use crate::http::{self, MAX_BODY_LEN};
use crate::runtime;
use crate::tls::{self, DeadlineTcpStream, RootCertPolicy};
use bytes::Bytes;
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

/// Largest set of response headers accepted; `h2` allows 16 MiB by default.
const MAX_HEADER_LIST_SIZE: u32 = 16 * 1024;

/// Performs a DoH `POST` over HTTP/2 (or HTTP/1.1 if `allow_http1_fallback` is
/// `true` and the server doesn't select `h2` during ALPN).
///
/// # Errors
/// Returns [`ResolverError::TlsSetup`], [`ResolverError::Connect`],
/// [`ResolverError::TlsIo`], or [`ResolverError::Http`] on failure.
#[allow(clippy::too_many_arguments)]
pub(crate) fn post_dns_message(
    server: &str,
    bootstrap: Option<IpAddr>,
    port: u16,
    path: &str,
    body: &[u8],
    policy: &RootCertPolicy,
    allow_http1_fallback: bool,
    timeout: Duration,
) -> Result<Vec<u8>, ResolverError> {
    if timeout.is_zero() {
        return Err(ResolverError::Connect(
            format!("{server}:{port}"),
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "timeout must be non-zero"),
        ));
    }
    validate_request_target(server, path)?;

    let alpn: &[&[u8]] = if allow_http1_fallback {
        &[b"h2", b"http/1.1"]
    } else {
        &[b"h2"]
    };
    let tls_config = tls::build_client_config(policy, alpn)?;
    let deadline = Instant::now().checked_add(timeout);

    let outcome = runtime::block_on(async move {
        tokio::time::timeout(timeout, async {
            let tls_stream = connect_tls(tls_config, server, bootstrap, port).await?;
            // Without ALPN the server speaks HTTP/1.1 (RFC 9113 §3.2).
            match tls_stream.get_ref().1.alpn_protocol() {
                Some(b"h2") => post_async(tls_stream, server, path, body)
                    .await
                    .map(Outcome::Done),
                _ if allow_http1_fallback => {
                    let (tcp, tls) = tls_stream.into_inner();
                    let tcp = tcp.into_std().map_err(ResolverError::TlsIo)?;
                    Ok(Outcome::Http1(tcp, Box::new(tls)))
                }
                _ => Err(ResolverError::Http(
                    "server did not negotiate HTTP/2".to_string(),
                )),
            }
        })
        .await
        .map_err(|_| {
            ResolverError::Connect(
                format!("{server}:{port}"),
                std::io::Error::new(std::io::ErrorKind::TimedOut, "HTTP/2 request timed out"),
            )
        })?
    })?;

    match outcome {
        Outcome::Done(response) => Ok(response),
        Outcome::Http1(tcp, tls) => {
            // From here on it's the same as for the HTTP/1.1-only client.
            tcp.set_nonblocking(false).map_err(ResolverError::TlsIo)?;
            let mut stream = StreamOwned::new(*tls, DeadlineTcpStream::new(tcp, deadline));
            http::write_post_request(&mut stream, server, path, body)?;
            http::read_response(&mut stream)
        }
    }
}

enum Outcome {
    /// The body of the HTTP/2 response.
    Done(Vec<u8>),
    /// A connection on which the server chose HTTP/1.1.
    Http1(std::net::TcpStream, Box<ClientConnection>),
}

fn validate_request_target(server: &str, path: &str) -> Result<(), ResolverError> {
    if !path.starts_with('/') || !path.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(ResolverError::Http(format!(
            "invalid request path {path:?}"
        )));
    }
    if server.is_empty() || !server.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(ResolverError::Http(format!("invalid authority {server:?}")));
    }
    Ok(())
}

async fn connect_tls(
    tls_config: Arc<rustls::ClientConfig>,
    server: &str,
    bootstrap: Option<IpAddr>,
    port: u16,
) -> Result<TlsStream<TcpStream>, ResolverError> {
    let addrs = tls::lookup_addrs(server, bootstrap, port).await?;
    let tcp = runtime::connect_any(&addrs, TcpStream::connect)
        .await
        .map_err(|e| {
            ResolverError::Connect(
                server.to_string(),
                e.unwrap_or_else(|| std::io::Error::other("connect failed")),
            )
        })?;
    let server_name = ServerName::try_from(server.to_string())
        .map_err(|e| ResolverError::TlsSetup(e.to_string()))?;
    TlsConnector::from(tls_config)
        .connect(server_name, tcp)
        .await
        .map_err(ResolverError::TlsIo)
}

async fn post_async(
    tls_stream: TlsStream<TcpStream>,
    server: &str,
    path: &str,
    body: &[u8],
) -> Result<Vec<u8>, ResolverError> {
    let (mut send_request, connection) = h2::client::Builder::new()
        .max_header_list_size(MAX_HEADER_LIST_SIZE)
        .enable_push(false)
        .handshake::<_, Bytes>(tls_stream)
        .await
        .map_err(|e| ResolverError::Http(format!("HTTP/2 handshake failed: {e}")))?;
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });

    let authority = if server.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{server}]")
    } else {
        server.to_string()
    };
    let uri = format!("https://{authority}{path}");
    let req = ::http::Request::builder()
        .method(::http::Method::POST)
        .uri(uri)
        .header(::http::header::CONTENT_TYPE, "application/dns-message")
        .header(::http::header::ACCEPT, "application/dns-message")
        // Optional in HTTP/2, but Cloudflare rejects a POST without it.
        .header(::http::header::CONTENT_LENGTH, body.len())
        .body(())
        .map_err(|e| ResolverError::Http(format!("failed to build HTTP/2 request: {e}")))?;

    let (response_fut, mut send_stream) = send_request
        .send_request(req, false)
        .map_err(|e| ResolverError::Http(format!("HTTP/2 send_request failed: {e}")))?;
    send_stream
        .send_data(Bytes::copy_from_slice(body), true)
        .map_err(|e| ResolverError::Http(format!("HTTP/2 send_data failed: {e}")))?;

    let response = response_fut
        .await
        .map_err(|e| ResolverError::Http(format!("HTTP/2 response failed: {e}")))?;
    validate_response_headers(response.status(), response.headers())?;

    let mut recv_body = response.into_body();
    let mut out = Vec::new();
    while let Some(chunk) = recv_body.data().await {
        let chunk = chunk.map_err(|e| ResolverError::Http(format!("HTTP/2 body error: {e}")))?;
        if out.len().saturating_add(chunk.len()) > MAX_BODY_LEN {
            return Err(ResolverError::Http(format!(
                "HTTP/2 response exceeds {MAX_BODY_LEN}-byte limit"
            )));
        }
        out.extend_from_slice(&chunk);
        let _ = recv_body.flow_control().release_capacity(chunk.len());
    }

    drop(send_request);
    driver.abort();
    Ok(out)
}

fn validate_response_headers(
    status: ::http::StatusCode,
    headers: &::http::HeaderMap,
) -> Result<(), ResolverError> {
    if status != ::http::StatusCode::OK {
        return Err(ResolverError::Http(format!(
            "server returned HTTP {} (expected 200)",
            status.as_u16()
        )));
    }
    let ct = headers
        .get(::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ResolverError::Http("missing Content-Type: application/dns-message".to_string())
        })?;
    let media_type = ct.split(';').next().unwrap_or("").trim();
    if !media_type.eq_ignore_ascii_case("application/dns-message") {
        return Err(ResolverError::Http(format!(
            "unexpected Content-Type {ct:?}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message;
    use std::io::{BufRead, Write};
    use std::net::Ipv4Addr;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    #[test]
    fn http2_doh_loopback_round_trip() {
        let server_cfg = tls::tests::test_server_config(&[b"h2"]);
        let (tx, rx) = std::sync::mpsc::channel();
        let server_thread = std::thread::spawn(move || {
            let srv_rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            srv_rt.block_on(async move {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = listener.local_addr().unwrap().port();
                tx.send(port).unwrap();

                let acceptor = TlsAcceptor::from(server_cfg);
                let (tcp, _) = listener.accept().await.unwrap();
                let tls = acceptor.accept(tcp).await.unwrap();
                let mut conn = h2::server::handshake(tls).await.unwrap();
                let (req, mut respond) = conn.accept().await.unwrap().unwrap();
                // The body arrives only while the connection is being polled.
                let connection =
                    tokio::spawn(async move { while conn.accept().await.is_some() {} });
                let length = req.headers().get("content-length").cloned();
                let mut body = req.into_body();
                let mut query = Vec::new();
                while let Some(chunk) = body.data().await {
                    query.extend_from_slice(&chunk.unwrap());
                }
                assert!(net_dns::Packet::parse(&query).is_ok());
                // Cloudflare answers 400 without a Content-Length.
                let sent = length.and_then(|v| v.to_str().ok()?.parse().ok());
                let status = if sent == Some(query.len()) { 200 } else { 400 };

                let dns_resp = message::tests::synthetic_a_response(
                    "example.com",
                    0,
                    Ipv4Addr::new(192, 0, 2, 42),
                    120,
                );
                let resp = ::http::Response::builder()
                    .status(status)
                    .header("content-type", "application/dns-message")
                    .body(())
                    .unwrap();
                let mut send = respond.send_response(resp, false).unwrap();
                send.send_data(Bytes::from(dns_resp), true).unwrap();
                let _ = connection.await;
            });
        });
        let port = rx.recv().unwrap();

        let query = message::build_query("example.com", 0).unwrap();
        let raw = post_dns_message(
            "resolver.test",
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            port,
            "/dns-query",
            &query,
            &tls::tests::test_root_policy(),
            false,
            Duration::from_secs(10),
        )
        .unwrap();
        let addrs = message::parse_response(&raw, 0, "example.com").unwrap();
        assert_eq!(addrs, vec![Ipv4Addr::new(192, 0, 2, 42)]);
        server_thread.join().unwrap();
    }

    #[derive(Clone, Copy)]
    enum Ending {
        CloseNotify,
        BareEof,
        KeepOpen,
    }

    /// Serves one HTTP/1.1 response per connection, ended as told.
    fn spawn_http1_server(alpn: &[&[u8]], chunked: bool, ending: Ending) -> u16 {
        let cfg = tls::tests::test_server_config(alpn);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let conn = rustls::ServerConnection::new(cfg).unwrap();
            let mut stream = StreamOwned::new(conn, tcp);
            loop {
                let mut line = String::new();
                stream.read_line(&mut line).unwrap();
                if line == "\r\n" {
                    break;
                }
            }
            let ip = Ipv4Addr::new(192, 0, 2, 43);
            let body = message::tests::synthetic_a_response("example.com", 0, ip, 60);
            let len = body.len();
            let head = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n";
            if chunked {
                write!(
                    stream,
                    "{head}Transfer-Encoding: chunked\r\n\r\n{len:x}\r\n"
                )
                .unwrap();
                stream.write_all(&body).unwrap();
                stream.write_all(b"\r\n0\r\n\r\n").unwrap();
            } else {
                write!(stream, "{head}Content-Length: {len}\r\n\r\n").unwrap();
                stream.write_all(&body).unwrap();
            }
            if matches!(ending, Ending::CloseNotify) {
                stream.conn.send_close_notify();
            }
            let _ = stream.flush();
            if !matches!(ending, Ending::KeepOpen) {
                let _ = stream.sock.shutdown(std::net::Shutdown::Write);
            }
            // Until the client is done with it.
            let _ = std::io::copy(&mut stream.sock, &mut std::io::sink());
        });
        port
    }

    fn post(port: u16, fallback: bool) -> Result<Vec<u8>, ResolverError> {
        post_dns_message(
            "resolver.test",
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            port,
            "/dns-query",
            &message::build_query("example.com", 0).unwrap(),
            &tls::tests::test_root_policy(),
            fallback,
            Duration::from_secs(4),
        )
    }

    #[test]
    fn falls_back_to_http1_however_the_server_ends_the_response() {
        for alpn in [&[b"http/1.1".as_slice()][..], &[]] {
            for ending in [Ending::CloseNotify, Ending::BareEof, Ending::KeepOpen] {
                for chunked in [false, true] {
                    let raw = post(spawn_http1_server(alpn, chunked, ending), true).unwrap();
                    assert_eq!(
                        message::parse_response(&raw, 0, "example.com").unwrap(),
                        [Ipv4Addr::new(192, 0, 2, 43)]
                    );
                }
            }
        }
    }

    #[test]
    fn http2_only_refuses_a_server_that_did_not_choose_it() {
        let port = spawn_http1_server(&[], false, Ending::KeepOpen);
        assert!(matches!(post(port, false), Err(ResolverError::Http(_))));
    }

    #[test]
    fn a_header_flood_ends_the_request() {
        let cfg = tls::tests::test_server_config(&[b"h2"]);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let conn = rustls::ServerConnection::new(cfg).unwrap();
            let mut stream = StreamOwned::new(conn, tcp);
            stream.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).unwrap(); // SETTINGS
            // HEADERS on stream 1 without END_HEADERS, then CONTINUATIONs
            // forever, all repeating one literal header.
            let field = b"\x00\x01a\x01b".repeat(1000);
            let mut kind = 1;
            loop {
                let len = u32::try_from(field.len()).unwrap().to_be_bytes();
                let mut frame = len.get(1..).unwrap().to_vec();
                frame.extend_from_slice(&[kind, 0, 0, 0, 0, 1]);
                frame.extend_from_slice(&field);
                if stream.write_all(&frame).is_err() {
                    break;
                }
                kind = 9;
            }
        });
        let start = Instant::now();
        assert!(post(port, false).is_err());
        assert!(start.elapsed() < Duration::from_secs(8));
    }
}
