//! QUIC handshakes as seen by [`handle_quic`]: several connections between
//! the same endpoints, Retry, connection ID changes, and memory use.

use std::net::Ipv4Addr;

use crate::{
    cli::Args,
    context::SniffContext,
    flow::FlowMetadata,
    quic::{Endpoints, handle_quic},
    quic_crypto::{
        QUIC_VERSION_1, QUIC_VERSION_2, derive_initial_keys_for_version, encrypt_initial,
    },
};

const CLIENT_SCID: &[u8] = &[9; 4];
const SERVER_SCID: &[u8] = &[7; 8];

fn args() -> Args {
    Args {
        interface: None,
        host: None,
        port: None,
        max_packets: None,
        verbose: false,
        hex: false,
        hex_limit: 512,
        no_color: true,
        write: None,
        drop_privileges_to: None,
        protocols: Vec::new(),
    }
}

/// A capture of one client socket talking to one server.
struct Wire {
    ctx: SniffContext,
    version: u32,
}

impl Wire {
    fn new() -> Self {
        Self {
            ctx: SniffContext::new(),
            version: QUIC_VERSION_1,
        }
    }

    fn send(&self, from_client: bool, packet: &[u8]) {
        let (client, server) = ([10, 0, 0, 1], [10, 0, 0, 2]);
        let endpoints = if from_client {
            Endpoints {
                src: client.into(),
                dst: server.into(),
                sport: 5000,
                dport: 443,
            }
        } else {
            Endpoints {
                src: server.into(),
                dst: client.into(),
                sport: 443,
                dport: 5000,
            }
        };
        assert!(handle_quic(endpoints, packet, &args(), &self.ctx));
    }

    /// A client Initial to `dcid`, protected with keys from `key_dcid`.
    fn client(&self, key_dcid: &[u8], dcid: &[u8], frames: &[u8]) {
        let (keys, _) = derive_initial_keys_for_version(key_dcid, self.version);
        let header = initial_header(self.version, dcid, CLIENT_SCID, frames.len());
        self.send(true, &encrypt_initial(&keys, &header, frames));
    }

    fn server(&self, key_dcid: &[u8], frames: &[u8]) {
        let (_, keys) = derive_initial_keys_for_version(key_dcid, self.version);
        let header = initial_header(self.version, CLIENT_SCID, SERVER_SCID, frames.len());
        self.send(false, &encrypt_initial(&keys, &header, frames));
    }

    fn flow(&self) -> FlowMetadata {
        let flows = self.ctx.flows.snapshot();
        assert_eq!(flows.len(), 1);
        flows.into_iter().next().unwrap().1.metadata
    }

    fn sni(&self) -> Option<String> {
        self.flow().sni
    }
}

fn long_header(first: u8, version: u32, dcid: &[u8], scid: &[u8]) -> Vec<u8> {
    let mut out = vec![first];
    out.extend(version.to_be_bytes());
    out.push(dcid.len() as u8);
    out.extend(dcid);
    out.push(scid.len() as u8);
    out.extend(scid);
    out
}

/// Everything before the (4-byte) packet number.
fn initial_header(version: u32, dcid: &[u8], scid: &[u8], plaintext_len: usize) -> Vec<u8> {
    let first = if version == QUIC_VERSION_2 {
        0xd3
    } else {
        0xc3
    };
    let mut out = long_header(first, version, dcid, scid);
    out.push(0); // no token
    out.extend((0x4000 | (4 + plaintext_len + 16) as u16).to_be_bytes());
    out
}

fn crypto(offset: usize, data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x06];
    out.extend((0x8000_0000 | offset as u32).to_be_bytes());
    out.extend((0x4000 | data.len() as u16).to_be_bytes());
    out.extend(data);
    out
}

fn with_len(data: &[u8]) -> Vec<u8> {
    [&(data.len() as u16).to_be_bytes(), data].concat()
}

fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    [&[kind, 0], with_len(body).as_slice()].concat()
}

fn client_hello(sni: &str) -> Vec<u8> {
    let name = [&[0], with_len(sni.as_bytes()).as_slice()].concat();
    let extension = [vec![0, 0], with_len(&with_len(&name))].concat();
    let mut body = vec![3, 3];
    body.extend([0; 33]); // random, empty session ID
    body.extend([0, 2, 0x13, 1, 1, 0]); // ciphers, compression
    body.extend(with_len(&extension));
    message(1, &body)
}

fn server_hello(random: &[u8; 32]) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend(random);
    body.extend([0, 0x13, 1, 0]); // session ID, cipher, compression
    body.extend(with_len(&[0, 0x2b, 0, 2, 3, 4]));
    message(2, &body)
}

/// `random` of a HelloRetryRequest (RFC 8446 §4.1.3).
const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

#[test]
fn a_second_connection_from_the_same_socket_replaces_the_first() {
    for version in [QUIC_VERSION_1, QUIC_VERSION_2] {
        let mut wire = Wire::new();
        wire.version = version;
        wire.client(&[1; 8], &[1; 8], &crypto(0, &client_hello("first.example")));
        wire.server(&[1; 8], &crypto(0, &server_hello(&[5; 32])));
        assert_eq!(wire.sni().as_deref(), Some("first.example"));
        assert!(wire.flow().ja4s.is_some());
        wire.client(
            &[2; 8],
            &[2; 8],
            &crypto(0, &client_hello("second.example")),
        );
        assert_eq!(wire.sni().as_deref(), Some("second.example"));
        assert_eq!(wire.flow().ja4s, None);
        wire.server(&[2; 8], &crypto(0, &server_hello(&[5; 32])));
        assert!(wire.flow().ja4s.is_some());
    }
}

#[test]
fn does_not_join_pieces_of_different_connections() {
    let wire = Wire::new();
    let old = client_hello("aaaaaaaaaaaaaaaaaaaa.old");
    let new = client_hello("bbbbbbbbbbbbbbbbbbbb.new");
    wire.client(&[1; 8], &[1; 8], &crypto(60, old.get(60..).unwrap()));
    wire.client(&[2; 8], &[2; 8], &crypto(0, new.get(..60).unwrap()));
    assert_eq!(wire.sni(), None);
    wire.client(&[2; 8], &[2; 8], &crypto(60, new.get(60..).unwrap()));
    assert_eq!(wire.sni().as_deref(), Some("bbbbbbbbbbbbbbbbbbbb.new"));
}

#[test]
fn reads_interleaved_handshakes_of_two_connections() {
    let wire = Wire::new();
    let (a, b) = (client_hello("a.example"), client_hello("b.example"));
    wire.client(&[1; 8], &[1; 8], &crypto(0, a.get(..40).unwrap()));
    wire.client(&[2; 8], &[2; 8], &crypto(0, b.get(..40).unwrap()));
    wire.client(&[1; 8], &[1; 8], &crypto(40, a.get(40..).unwrap()));
    assert_eq!(wire.sni().as_deref(), Some("a.example"));
    wire.client(&[2; 8], &[2; 8], &crypto(40, b.get(40..).unwrap()));
    assert_eq!(wire.sni().as_deref(), Some("b.example"));
}

/// RFC 9001 §5.2: switching to the server's connection ID keeps the keys.
#[test]
fn follows_the_client_to_the_connection_id_the_server_chose() {
    let wire = Wire::new();
    let hello = client_hello("big.example");
    wire.client(&[1; 8], &[1; 8], &crypto(0, hello.get(..40).unwrap()));
    wire.server(&[1; 8], &[0x02, 0, 0, 0, 0]); // ACK
    wire.client(&[1; 8], SERVER_SCID, &crypto(40, hello.get(40..).unwrap()));
    assert_eq!(wire.sni().as_deref(), Some("big.example"));
}

/// RFC 9001 §5.2: after a Retry the keys come from the connection ID it gave,
/// but it is still the same connection.
#[test]
fn a_retry_continues_the_same_handshake() {
    let wire = Wire::new();
    let hello = client_hello("retry.example");
    wire.client(&[1; 8], &[1; 8], &crypto(0, hello.get(..40).unwrap()));
    let mut retry = long_header(0xf0, QUIC_VERSION_1, CLIENT_SCID, &[3; 8]);
    retry.extend([0xaa; 24]); // token, integrity tag
    wire.send(false, &retry);
    wire.client(&[3; 8], &[3; 8], &crypto(40, hello.get(40..).unwrap()));
    assert_eq!(wire.sni().as_deref(), Some("retry.example"));
    wire.server(&[3; 8], &crypto(0, &server_hello(&[5; 32])));
    assert!(wire.flow().ja4s.is_some());
}

#[test]
fn reads_the_hellos_that_follow_a_hello_retry_request() {
    let wire = Wire::new();
    let first = client_hello("first.example");
    let hrr = server_hello(&HRR_RANDOM);
    wire.client(&[1; 8], &[1; 8], &crypto(0, &first));
    wire.server(&[1; 8], &crypto(0, &hrr));
    let second = client_hello("second.example");
    wire.client(&[1; 8], SERVER_SCID, &crypto(first.len(), &second));
    assert_eq!(wire.sni().as_deref(), Some("second.example"));
    assert_eq!(wire.flow().ja4s, None);
    let hello = server_hello(&[5; 32]);
    wire.server(&[1; 8], &crypto(hrr.len(), &hello));
    assert!(wire.flow().ja4s.is_some());
}

#[test]
fn finds_a_hello_behind_a_long_run_of_padding() {
    let wire = Wire::new();
    let frames = [vec![0; 600], crypto(0, &client_hello("padded.example"))].concat();
    wire.client(&[1; 8], &[1; 8], &frames);
    assert_eq!(wire.sni().as_deref(), Some("padded.example"));
}

/// Forged Initials from many addresses, each leaving a gap to wait for.
#[test]
fn unfinished_handshakes_share_one_memory_limit() {
    const LIMIT: usize = 256 * 1024;
    let ctx = SniffContext::new();
    ctx.quic.set_max_handshake_memory(LIMIT);
    let (keys, _) = derive_initial_keys_for_version(&[1; 8], QUIC_VERSION_1);
    let frames = crypto(1, &[0xaa; 1000]);
    let header = initial_header(QUIC_VERSION_1, &[1; 8], CLIENT_SCID, frames.len());
    let packet = encrypt_initial(&keys, &header, &frames);
    let from = |n: u32| Endpoints {
        src: Ipv4Addr::from(0x0b00_0000 + n).into(),
        dst: [10, 0, 0, 2].into(),
        sport: 5000,
        dport: 443,
    };
    for n in 0..1000 {
        handle_quic(from(n), &packet, &args(), &ctx);
        assert!(ctx.quic.handshake_memory() <= LIMIT);
    }
    assert!(ctx.quic.handshake_memory() > LIMIT / 2);

    // A real handshake is still read while the limit is reached.
    let hello = client_hello("real.example");
    for (offset, piece) in [(0, hello.get(..40)), (40, hello.get(40..))] {
        let frames = crypto(offset, piece.unwrap());
        let header = initial_header(QUIC_VERSION_1, &[1; 8], CLIENT_SCID, frames.len());
        let packet = encrypt_initial(&keys, &header, &frames);
        handle_quic(from(5000), &packet, &args(), &ctx);
    }
    let read = |flow: &FlowMetadata| flow.sni.as_deref() == Some("real.example");
    assert!(ctx.flows.snapshot().iter().any(|(_, f)| read(&f.metadata)));
}
