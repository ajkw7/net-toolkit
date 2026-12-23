//! DNS-over-QUIC (RFC 9250) client over `quinn`.
//!
//! Each query opens a fresh bidirectional QUIC stream, sends a 2-byte
//! big-endian length prefix followed by the DNS wire message (with message ID
//! set to `0` per RFC 9250 §4.2.1), finishes the send stream, reads the
//! 2-byte length-prefixed response, and closes the connection cleanly with
//! error code `0`.

use crate::error::ResolverError;
use crate::message::{self, DnsResponse, QueryOptions};
use crate::tls::{self, RootCertPolicy};
use crate::{quic, runtime};
use net_dns::Type;
use quinn::{Connection, VarInt};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

/// The IANA-assigned port for DNS-over-QUIC (RFC 9250 §4.1.1).
pub const PORT: u16 = 853;
/// The ALPN protocol identifier for DoQ (RFC 9250 §4.1).
pub const ALPN: &[u8] = b"doq";
/// RFC 9250 §4.2.1 requires message ID 0 on every DoQ query.
const QUERY_ID: u16 = 0;

/// Resolves `name`'s `A` records over DoQ using the OS native root store.
///
/// # Errors
/// Returns [`ResolverError`] on setup, connection, QUIC, or DNS errors.
pub fn resolve_a(
    name: &str,
    server: &str,
    timeout: Duration,
) -> Result<Vec<Ipv4Addr>, ResolverError> {
    let resp = resolve_records_with_policy(
        name,
        Type::A.0,
        server,
        None,
        PORT,
        QueryOptions::default(),
        &RootCertPolicy::default(),
        timeout,
    )?;
    resp.extract_a()
}

/// [`resolve_a`], connecting directly to `bootstrap` while verifying the TLS
/// certificate for `server`.
///
/// # Errors
/// See [`resolve_a`].
pub fn resolve_a_via(
    name: &str,
    server: &str,
    bootstrap: IpAddr,
    timeout: Duration,
) -> Result<Vec<Ipv4Addr>, ResolverError> {
    let resp = resolve_records_with_policy(
        name,
        Type::A.0,
        server,
        Some(bootstrap),
        PORT,
        QueryOptions::default(),
        &RootCertPolicy::default(),
        timeout,
    )?;
    resp.extract_a()
}

/// Resolves `name`'s `AAAA` records over DoQ using the OS native root store.
///
/// # Errors
/// Returns [`ResolverError`] on setup, connection, QUIC, or DNS errors.
pub fn resolve_aaaa(
    name: &str,
    server: &str,
    timeout: Duration,
) -> Result<Vec<Ipv6Addr>, ResolverError> {
    let resp = resolve_records_with_policy(
        name,
        Type::AAAA.0,
        server,
        None,
        PORT,
        QueryOptions::default(),
        &RootCertPolicy::default(),
        timeout,
    )?;
    resp.extract_aaaa()
}

/// [`resolve_aaaa`], connecting directly to `bootstrap` while verifying the
/// TLS certificate for `server`.
///
/// # Errors
/// See [`resolve_aaaa`].
pub fn resolve_aaaa_via(
    name: &str,
    server: &str,
    bootstrap: IpAddr,
    timeout: Duration,
) -> Result<Vec<Ipv6Addr>, ResolverError> {
    let resp = resolve_records_with_policy(
        name,
        Type::AAAA.0,
        server,
        Some(bootstrap),
        PORT,
        QueryOptions::default(),
        &RootCertPolicy::default(),
        timeout,
    )?;
    resp.extract_aaaa()
}

/// Resolves both `A` and `AAAA` IP addresses for `name` over DoQ.
///
/// # Errors
/// Returns [`ResolverError`] if both lookups fail.
pub fn resolve_ips(
    name: &str,
    server: &str,
    bootstrap: Option<IpAddr>,
    timeout: Duration,
) -> Result<Vec<IpAddr>, ResolverError> {
    let a = resolve_records_with_policy(
        name,
        Type::A.0,
        server,
        bootstrap,
        PORT,
        QueryOptions::default(),
        &RootCertPolicy::default(),
        timeout,
    )
    .and_then(|r| r.extract_ips());
    let aaaa = resolve_records_with_policy(
        name,
        Type::AAAA.0,
        server,
        bootstrap,
        PORT,
        QueryOptions::default(),
        &RootCertPolicy::default(),
        timeout,
    )
    .and_then(|r| r.extract_ips());
    merge_ip_results(a, aaaa)
}

/// Resolves arbitrary DNS record type `qtype` over DoQ.
///
/// # Errors
/// Returns [`ResolverError`] on setup, connection, QUIC, or DNS errors.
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

/// Resolves arbitrary DNS record type `qtype` over DoQ with an explicit
/// `port` and [`RootCertPolicy`].
///
/// # Errors
/// Returns [`ResolverError`] on setup, connection, QUIC, or DNS errors.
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
    let query = message::build_query_with_options(name, QUERY_ID, qtype, opts)?;
    let raw = exchange_wire_query(server, bootstrap, port, &query, policy, timeout)?;
    message::parse_dns_response(&raw, QUERY_ID, name, qtype)
}

pub(crate) fn exchange_wire_query(
    server: &str,
    bootstrap: Option<IpAddr>,
    port: u16,
    query: &[u8],
    policy: &RootCertPolicy,
    timeout: Duration,
) -> Result<Vec<u8>, ResolverError> {
    let qlen = u16::try_from(query.len())
        .map_err(|_| ResolverError::DnsMessage("query too long for DoQ framing".to_string()))?;
    let tls_cfg = tls::build_client_config(policy, &[ALPN])?;

    let mut framed = Vec::with_capacity(2 + query.len());
    framed.extend_from_slice(&qlen.to_be_bytes());
    framed.extend_from_slice(query);

    runtime::block_on(async move {
        tokio::time::timeout(timeout, async {
            let conn = quic::connect(tls_cfg, server, bootstrap, port).await?;
            doq_exchange(&conn, &framed).await
        })
        .await
        .map_err(|_| ResolverError::Quic(format!("DoQ query to {server}:{port} timed out")))?
    })
}

async fn doq_exchange(conn: &Connection, framed_query: &[u8]) -> Result<Vec<u8>, ResolverError> {
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| ResolverError::Quic(format!("failed to open DoQ bidi stream: {e}")))?;
    send.write_all(framed_query)
        .await
        .map_err(|e| ResolverError::Quic(format!("DoQ write failed: {e}")))?;
    send.finish()
        .map_err(|e| ResolverError::Quic(format!("DoQ finish failed: {e}")))?;

    let mut len_bytes = [0u8; 2];
    recv.read_exact(&mut len_bytes)
        .await
        .map_err(|e| ResolverError::Quic(format!("DoQ response length read failed: {e}")))?;
    let resp_len = usize::from(u16::from_be_bytes(len_bytes));
    let mut resp = vec![0u8; resp_len];
    recv.read_exact(&mut resp)
        .await
        .map_err(|e| ResolverError::Quic(format!("DoQ response body read failed: {e}")))?;

    // Closing takes several round trips; quinn does it in the background.
    conn.close(VarInt::from_u32(0), b"");
    Ok(resp)
}

/// Combines an `A` and an `AAAA` lookup. One of them failing is tolerated
/// only if the other found addresses: "none" would hide the failure.
pub(crate) fn merge_ip_results(
    a: Result<Vec<IpAddr>, ResolverError>,
    aaaa: Result<Vec<IpAddr>, ResolverError>,
) -> Result<Vec<IpAddr>, ResolverError> {
    match (a, aaaa) {
        (Ok(mut v4), Ok(v6)) => {
            v4.extend(v6);
            Ok(v4)
        }
        (Ok(addrs), Err(e)) | (Err(e), Ok(addrs)) if addrs.is_empty() => Err(e),
        (Ok(addrs), Err(_)) | (Err(_), Ok(addrs)) => Ok(addrs),
        (Err(e), Err(_)) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;
    use std::sync::{Arc, mpsc};
    use std::time::Instant;

    const ANSWER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);

    fn spawn_doq_server() -> u16 {
        spawn_timed_server().0
    }

    /// Also reports when an answer was sent.
    fn spawn_timed_server() -> (u16, mpsc::Receiver<Instant>) {
        let (answered, times) = mpsc::channel();
        let port = quic::tests::spawn_server(ALPN, move |conn| serve_one(conn, answered.clone()));
        (port, times)
    }

    async fn serve_one(conn: Connection, answered: mpsc::Sender<Instant>) {
        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
        // Ends only if the client sent FIN (RFC 9250 §4.2).
        let framed = recv.read_to_end(4096).await.unwrap();
        let (len, query) = framed.split_at(2);
        assert_eq!(len, u16::try_from(query.len()).unwrap().to_be_bytes());
        let pkt = net_dns::Packet::parse(query).unwrap();
        assert_eq!(pkt.header.id, 0); // RFC 9250 §4.2.1

        let resp = message::tests::synthetic_a_response("example.com", 0, ANSWER, 90);
        let len = u16::try_from(resp.len()).unwrap();
        send.write_all(&len.to_be_bytes()).await.unwrap();
        send.write_all(&resp).await.unwrap();
        send.finish().unwrap();
        let _ = answered.send(Instant::now());
        conn.closed().await;
    }

    fn query(port: u16, timeout: Duration) -> Result<Vec<Ipv4Addr>, ResolverError> {
        resolve_records_with_policy(
            "example.com",
            Type::A.0,
            "resolver.test",
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            port,
            QueryOptions::default(),
            &tls::tests::test_root_policy(),
            timeout,
        )?
        .extract_a()
    }

    #[test]
    fn doq_loopback_round_trip() {
        let port = spawn_doq_server();
        assert_eq!(query(port, Duration::from_secs(10)).unwrap(), [ANSWER]);
    }

    #[test]
    fn works_when_called_inside_a_runtime() {
        let port = spawn_doq_server();
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let addrs = rt.block_on(async { query(port, Duration::from_secs(10)) });
        assert_eq!(addrs.unwrap(), [ANSWER]);
    }

    /// Forwards datagrams for one client, holding each for `delay`.
    fn delaying_proxy(server: u16, delay: Duration) -> u16 {
        fn forward(from: Arc<UdpSocket>, to: impl Fn(&[u8]) + Send + Sync + 'static, d: Duration) {
            let to = Arc::new(to);
            let mut buf = [0u8; 2048];
            while let Ok(n) = from.recv(&mut buf) {
                let data = buf.get(..n).unwrap().to_vec();
                let to = Arc::clone(&to);
                std::thread::spawn(move || {
                    std::thread::sleep(d);
                    to(&data);
                });
            }
        }
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
        let back = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
        back.connect(("127.0.0.1", server)).unwrap();
        let port = front.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let (_, client) = front.peek_from(&mut buf).unwrap();
            let (f, b) = (Arc::clone(&front), Arc::clone(&back));
            std::thread::spawn(move || {
                forward(b, move |data| drop(f.send_to(data, client)), delay);
            });
            forward(front, move |data| drop(back.send(data)), delay);
        });
        port
    }

    #[test]
    fn an_answer_is_returned_without_waiting_for_the_close() {
        // The answer takes 100 ms to arrive. Draining the closed connection
        // takes three probe timeouts, here well over a second.
        let (server, answered) = spawn_timed_server();
        let port = delaying_proxy(server, Duration::from_millis(100));
        assert_eq!(query(port, Duration::from_secs(10)).unwrap(), [ANSWER]);
        let elapsed = answered.recv().unwrap().elapsed();
        assert!(elapsed < Duration::from_millis(700), "{elapsed:?}");
    }

    #[test]
    fn a_failed_lookup_is_not_reported_as_no_addresses() {
        let fail = || Err(ResolverError::Quic("down".to_string()));
        let v4 = IpAddr::V4(ANSWER);
        assert!(merge_ip_results(Ok(vec![]), fail()).is_err());
        assert!(merge_ip_results(fail(), Ok(vec![])).is_err());
        assert_eq!(merge_ip_results(Ok(vec![v4]), fail()).unwrap(), [v4]);
        assert_eq!(merge_ip_results(fail(), Ok(vec![v4])).unwrap(), [v4]);
        assert!(merge_ip_results(Ok(vec![]), Ok(vec![])).unwrap().is_empty());
    }
}
