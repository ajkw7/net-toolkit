//! Reticulum encrypted `Link` handshake and session state machine.

use crate::rns::crypto::{Identity, PublicIdentity, Token, TokenKey, truncated_hash};
use crate::rns::packet::{Context, DestinationType, Packet, PacketType};
use crate::rns::{
    LINK_MDU, LINK_SIGNALLING_LEN, MTU, PUBLIC_KEY_LEN, RnsError, RnsResult, SIGNATURE_LEN,
    TRUNCATED_HASH_LEN,
};
use rmpv::Value;
use std::time::{Duration, Instant};

/// Default signalling bytes advertising `MTU = 500` and AES-256-CBC mode.
pub const DEFAULT_SIGNALLING_BYTES: [u8; LINK_SIGNALLING_LEN] = [0x20, 0x01, 0xF4];

/// Link mode AES-256-CBC, the only one current Reticulum versions enable.
const MODE_AES256_CBC: u8 = 1;

/// Longest keepalive interval, used on links with a high round-trip time.
const KEEPALIVE_MAX_SECS: f64 = 360.0;
/// Shortest keepalive interval.
const KEEPALIVE_MIN_SECS: f64 = 5.0;
/// Round-trip time at which the keepalive interval reaches its maximum.
const KEEPALIVE_MAX_RTT: f64 = 1.75;
/// Largest round-trip time taken seriously when a peer reports one.
const MAX_RTT_SECS: f64 = 120.0;

/// Payload of a keepalive sent by a link's initiator.
pub const KEEPALIVE_PING: u8 = 0xFF;
/// Payload of the responder's answer to a keepalive.
pub const KEEPALIVE_PONG: u8 = 0xFE;

/// Splits signalling bytes into `(mode, mtu)`.
fn parse_signalling(bytes: [u8; LINK_SIGNALLING_LEN]) -> (u8, usize) {
    let [a, b, c] = bytes;
    let mtu = (usize::from(a & 0x1F) << 16) | (usize::from(b) << 8) | usize::from(c);
    (a >> 5, mtu)
}

/// Link lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    /// Handshake sent or awaiting `LRRTT`.
    Pending,
    /// Handshake complete; encrypted traffic may flow.
    Active,
    /// Link closed or torn down.
    Closed,
}

/// Direction of a Link relative to this node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkDirection {
    /// Initiated by a remote peer.
    Inbound,
    /// Initiated locally.
    Outbound,
}

/// Stateful Reticulum encrypted Link session.
pub struct Link {
    /// Unique 16-byte link identifier derived from `LINKREQUEST` packet hash.
    pub link_id: [u8; TRUNCATED_HASH_LEN],
    /// Current lifecycle state.
    pub state: LinkState,
    /// Inbound or outbound direction.
    pub direction: LinkDirection,
    /// Peer's verified identity (always set on outbound; set after `LINKIDENTIFY` on inbound).
    pub remote_identity: Option<PublicIdentity>,
    /// Derived symmetric session key once ECDH completes.
    session_key: Option<TokenKey>,
    /// Initiator's ephemeral identity (retained until handshake completes).
    eph_identity: Option<Identity>,
    /// Handshake start timestamp for RTT calculation.
    started_at: Instant,
    /// Measured or received round-trip time in seconds.
    pub rtt: Option<f64>,
}

impl Link {
    /// Starts an outbound Link handshake to `peer_dest_hash` (`peer_identity`).
    /// Returns `(link, link_request_packet)`.
    pub fn initiate(
        peer_dest_hash: [u8; TRUNCATED_HASH_LEN],
        peer_identity: PublicIdentity,
    ) -> RnsResult<(Self, Packet)> {
        Self::initiate_with(peer_dest_hash, peer_identity, Identity::generate()?)
    }

    /// Like [`Self::initiate`], with ephemeral keys from
    /// [`crate::rns::stamp::stamped_link_keys`].
    pub fn initiate_with(
        peer_dest_hash: [u8; TRUNCATED_HASH_LEN],
        peer_identity: PublicIdentity,
        eph: Identity,
    ) -> RnsResult<(Self, Packet)> {
        let pub_bytes = eph.public_identity().to_bytes();
        let mut payload = Vec::with_capacity(PUBLIC_KEY_LEN + LINK_SIGNALLING_LEN);
        payload.extend_from_slice(&pub_bytes);
        payload.extend_from_slice(&DEFAULT_SIGNALLING_BYTES);

        let pkt = Packet::new_header1(
            DestinationType::Single,
            PacketType::LinkRequest,
            peer_dest_hash,
            Context::None,
            payload,
        );
        let link_id = pkt.truncated_hash();
        let link = Self {
            link_id,
            state: LinkState::Pending,
            direction: LinkDirection::Outbound,
            remote_identity: Some(peer_identity),
            session_key: None,
            eph_identity: Some(eph),
            started_at: Instant::now(),
            rtt: None,
        };
        Ok((link, pkt))
    }

    /// Accepts an incoming `LINKREQUEST` packet using the local destination `identity`.
    /// Returns `(link, lrproof_packet)`.
    pub fn accept_request(identity: &Identity, request_pkt: &Packet) -> RnsResult<(Self, Packet)> {
        if request_pkt.packet_type != PacketType::LinkRequest {
            return Err(RnsError::Wire("expected LINKREQUEST packet".into()));
        }
        let (keys, signalling) = request_pkt
            .data
            .split_at_checked(PUBLIC_KEY_LEN)
            .ok_or_else(|| RnsError::Wire("LINKREQUEST payload truncated".into()))?;
        let peer_pub = PublicIdentity::from_bytes(keys)?;
        if !signalling.is_empty() {
            let bytes = <[u8; LINK_SIGNALLING_LEN]>::try_from(signalling)
                .map_err(|_| RnsError::Wire("LINKREQUEST has the wrong length".into()))?;
            let (mode, mtu) = parse_signalling(bytes);
            if mode != MODE_AES256_CBC {
                return Err(RnsError::Crypto(format!("unsupported link mode {mode}")));
            }
            if mtu < MTU {
                return Err(RnsError::Wire(format!("unsupported link MTU {mtu}")));
            }
        }

        let link_id = request_pkt.truncated_hash();
        let resp_eph = Identity::generate()?;
        let shared = resp_eph.x25519_exchange(&peer_pub.x25519_pub);
        let session_key = TokenKey::derive_hkdf_aes256(&shared, &link_id, &[])?;

        // The peer may offer a larger MTU than this implementation handles;
        // the value in our proof is the one both sides then use.
        let signalling = DEFAULT_SIGNALLING_BYTES;
        let resp_eph_x25519 = resp_eph.public_identity().x25519_pub;
        let signed = proof_message(
            &link_id,
            &resp_eph_x25519,
            &identity.public_identity().ed25519_pub,
            &signalling,
        );
        let sig = identity.sign(&signed)?;

        let mut proof_data = Vec::with_capacity(SIGNATURE_LEN + 32 + LINK_SIGNALLING_LEN);
        proof_data.extend_from_slice(&sig);
        proof_data.extend_from_slice(&resp_eph_x25519);
        proof_data.extend_from_slice(&signalling);

        let proof_pkt = Packet::new_header1(
            DestinationType::Link,
            PacketType::Proof,
            link_id,
            Context::LrProof,
            proof_data,
        );

        let link = Self {
            link_id,
            state: LinkState::Pending,
            direction: LinkDirection::Inbound,
            remote_identity: None,
            session_key: Some(session_key),
            eph_identity: None,
            started_at: Instant::now(),
            rtt: None,
        };
        Ok((link, proof_pkt))
    }

    /// Initiator validates an incoming `LRPROOF` packet, activates the link,
    /// and returns the encrypted `LRRTT` packet to transmit.
    pub fn handle_lrproof(&mut self, proof_pkt: &Packet) -> RnsResult<Packet> {
        if self.direction != LinkDirection::Outbound || self.state != LinkState::Pending {
            return Err(RnsError::Wire("unexpected LRPROOF for link state".into()));
        }
        let (sig, rest) = proof_pkt
            .data
            .split_at_checked(SIGNATURE_LEN)
            .ok_or_else(|| RnsError::Wire("LRPROOF payload truncated".into()))?;
        let (resp_eph_x25519, signalling) = rest
            .split_first_chunk::<32>()
            .ok_or_else(|| RnsError::Wire("LRPROOF payload truncated".into()))?;

        let eph = self
            .eph_identity
            .as_ref()
            .ok_or_else(|| RnsError::Crypto("missing initiator ephemeral key".into()))?;
        let peer_id = self
            .remote_identity
            .as_ref()
            .ok_or_else(|| RnsError::Crypto("missing peer identity".into()))?;
        let signed = proof_message(
            &self.link_id,
            resp_eph_x25519,
            &peer_id.ed25519_pub,
            signalling,
        );
        peer_id.verify(&signed, sig)?;
        if !signalling.is_empty() {
            let bytes = <[u8; LINK_SIGNALLING_LEN]>::try_from(signalling)
                .map_err(|_| RnsError::Wire("LRPROOF has the wrong length".into()))?;
            if parse_signalling(bytes) != (MODE_AES256_CBC, MTU) {
                return Err(RnsError::Wire("peer changed the link mode or MTU".into()));
            }
        }

        let shared = eph.x25519_exchange(resp_eph_x25519);
        let key = TokenKey::derive_hkdf_aes256(&shared, &self.link_id, &[])?;
        let rtt = self.started_at.elapsed().as_secs_f64();
        let rtt_bytes = rmp_serde::to_vec(&rtt)
            .map_err(|e| RnsError::Wire(format!("failed to encode RTT: {e}")))?;
        let enc_rtt = Token::encrypt(&key, &rtt_bytes)?;

        self.session_key = Some(key);
        self.eph_identity = None;
        self.rtt = Some(rtt);
        self.state = LinkState::Active;

        Ok(Packet::new_header1(
            DestinationType::Link,
            PacketType::Data,
            self.link_id,
            Context::LrRtt,
            enc_rtt,
        ))
    }

    /// Responder handles an encrypted `LRRTT` packet and activates the link.
    pub fn handle_lrrtt(&mut self, pkt: &Packet) -> RnsResult<()> {
        if self.direction != LinkDirection::Inbound {
            return Err(RnsError::Wire("LRRTT received on outbound link".into()));
        }
        let plain = self.decrypt(&pkt.data)?;
        let reported: f64 = rmp_serde::from_slice(&plain)
            .map_err(|e| RnsError::Wire(format!("invalid LRRTT payload: {e}")))?;
        let reported = if reported.is_finite() {
            reported.clamp(0.0, MAX_RTT_SECS)
        } else {
            0.0
        };
        if self.rtt.is_none() {
            // Unless this comes late, after other packets, it also shows the
            // round-trip time by itself.
            let measured = if self.state == LinkState::Pending {
                self.started_at.elapsed().as_secs_f64()
            } else {
                0.0
            };
            self.rtt = Some(measured.max(reported));
        }
        self.state = LinkState::Active;
        Ok(())
    }

    /// Records that the initiator of an inbound link has proven to hold the
    /// session key, which it does with any valid packet; so a lost `LRRTT` does
    /// not matter. Returns whether that activated the link.
    pub fn confirm(&mut self) -> bool {
        if self.state != LinkState::Pending || self.direction != LinkDirection::Inbound {
            return false;
        }
        // The time this took says nothing about the round-trip time.
        self.state = LinkState::Active;
        true
    }

    /// Encrypts `plaintext` with this link's derived session key.
    pub fn encrypt(&self, plaintext: &[u8]) -> RnsResult<Vec<u8>> {
        let key = self
            .session_key
            .as_ref()
            .ok_or_else(|| RnsError::Crypto("link session key not derived".into()))?;
        Token::encrypt(key, plaintext)
    }

    /// Verifies and decrypts `ciphertext` with this link's derived session key.
    pub fn decrypt(&self, ciphertext: &[u8]) -> RnsResult<Vec<u8>> {
        let key = self
            .session_key
            .as_ref()
            .ok_or_else(|| RnsError::Crypto("link session key not derived".into()))?;
        Token::decrypt(key, ciphertext)
    }

    /// Returns a cloned copy of the link's session key (for `Resource` encryption).
    pub fn session_key(&self) -> RnsResult<TokenKey> {
        self.session_key
            .clone()
            .ok_or_else(|| RnsError::Crypto("link session key not derived".into()))
    }

    /// Builds a `LINKIDENTIFY` packet proving `identity` owns this link.
    pub fn build_identify(&self, identity: &Identity) -> RnsResult<Packet> {
        let pub_bytes = identity.public_identity().to_bytes();
        let mut signed = Vec::with_capacity(TRUNCATED_HASH_LEN + PUBLIC_KEY_LEN);
        signed.extend_from_slice(&self.link_id);
        signed.extend_from_slice(&pub_bytes);
        let sig = identity.sign(&signed)?;

        let mut plain = Vec::with_capacity(PUBLIC_KEY_LEN + SIGNATURE_LEN);
        plain.extend_from_slice(&pub_bytes);
        plain.extend_from_slice(&sig);
        let enc = self.encrypt(&plain)?;
        Ok(Packet::new_header1(
            DestinationType::Link,
            PacketType::Data,
            self.link_id,
            Context::LinkIdentify,
            enc,
        ))
    }

    /// Validates an incoming `LINKIDENTIFY` packet and stores `remote_identity`.
    pub fn handle_identify(&mut self, pkt: &Packet) -> RnsResult<PublicIdentity> {
        if self.direction != LinkDirection::Inbound || self.remote_identity.is_some() {
            return Err(RnsError::Wire("unexpected LINKIDENTIFY".into()));
        }
        let plain = self.decrypt(&pkt.data)?;
        if plain.len() != PUBLIC_KEY_LEN + SIGNATURE_LEN {
            return Err(RnsError::Wire("invalid LINKIDENTIFY payload length".into()));
        }
        let pub_bytes = plain
            .get(..PUBLIC_KEY_LEN)
            .ok_or_else(|| RnsError::Wire("missing identify pubkey".into()))?;
        let sig = plain
            .get(PUBLIC_KEY_LEN..PUBLIC_KEY_LEN + SIGNATURE_LEN)
            .ok_or_else(|| RnsError::Wire("missing identify signature".into()))?;
        let peer_id = PublicIdentity::from_bytes(pub_bytes)?;

        let mut signed = Vec::with_capacity(TRUNCATED_HASH_LEN + PUBLIC_KEY_LEN);
        signed.extend_from_slice(&self.link_id);
        signed.extend_from_slice(pub_bytes);
        peer_id.verify(&signed, sig)?;
        self.remote_identity = Some(peer_id.clone());
        Ok(peer_id)
    }

    /// Builds a `KEEPALIVE` packet: a ping from the initiator, a pong from the responder.
    pub fn build_keepalive(&self) -> Packet {
        let payload = match self.direction {
            LinkDirection::Outbound => KEEPALIVE_PING,
            LinkDirection::Inbound => KEEPALIVE_PONG,
        };
        Packet::new_header1(
            DestinationType::Link,
            PacketType::Data,
            self.link_id,
            Context::Keepalive,
            vec![payload],
        )
    }

    /// Round-trip time in seconds, or a cautious guess while unknown.
    pub fn rtt_or_default(&self) -> f64 {
        self.rtt.unwrap_or(1.0)
    }

    /// How long this link may be idle before a keepalive is due.
    pub fn keepalive_interval(&self) -> Duration {
        let secs = self.rtt_or_default() * (KEEPALIVE_MAX_SECS / KEEPALIVE_MAX_RTT);
        Duration::from_secs_f64(secs.clamp(KEEPALIVE_MIN_SECS, KEEPALIVE_MAX_SECS))
    }

    /// Time since the handshake was started.
    pub fn age(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.started_at)
    }

    /// Marks this link closed. Returns the `LINKCLOSE` packet telling the peer,
    /// or `None` if the handshake never got far enough to encrypt one.
    pub fn close(&mut self) -> Option<Packet> {
        self.state = LinkState::Closed;
        let data = self.encrypt(&self.link_id).ok()?;
        Some(Packet::new_header1(
            DestinationType::Link,
            PacketType::Data,
            self.link_id,
            Context::LinkClose,
            data,
        ))
    }

    /// Whether `pkt` is a `LINKCLOSE` that only the peer could have sent.
    pub fn verify_close(&self, pkt: &Packet) -> bool {
        self.decrypt(&pkt.data)
            .is_ok_and(|plain| plain == self.link_id)
    }

    /// Computes a deterministic 16-byte path hash for a request path name.
    pub fn path_hash(path: &str) -> [u8; TRUNCATED_HASH_LEN] {
        truncated_hash(path.as_bytes())
    }

    /// Encodes a Link `REQUEST`. A request that fits one packet is identified by
    /// that packet's hash, a longer one, to be sent as a `Resource` with
    /// `FLAG_IS_REQUEST`, by the hash of its payload.
    pub fn encode_request(&self, path: &str, data: Value) -> RnsResult<EncodedRequest> {
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);
        let packed = pack(&Value::Array(vec![
            Value::F64(timestamp),
            Value::Binary(Self::path_hash(path).to_vec()),
            data,
        ]))?;
        Ok(match self.small_packet(Context::Request, &packed)? {
            Some(packet) => EncodedRequest {
                request_id: packet.truncated_hash(),
                body: LinkMessage::Packet(packet),
            },
            None => EncodedRequest {
                request_id: truncated_hash(&packed),
                body: LinkMessage::Resource(packed),
            },
        })
    }

    /// Decodes a Link `REQUEST` payload into `(path_hash, data)`.
    pub fn decode_request(raw_packed: &[u8]) -> RnsResult<([u8; TRUNCATED_HASH_LEN], Value)> {
        let bad = || RnsError::Wire("malformed link request".into());
        let value: Value = rmp_serde::from_slice(raw_packed).map_err(|_| bad())?;
        let Value::Array(fields) = value else {
            return Err(bad());
        };
        let [_, path_hash, data] = <[Value; 3]>::try_from(fields).map_err(|_| bad())?;
        let path_hash = path_hash
            .as_slice()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(bad)?;
        Ok((path_hash, data))
    }

    /// Encodes a Link `RESPONSE`; one too long for a packet is to be sent as a
    /// `Resource` with `FLAG_IS_RESPONSE`.
    pub fn encode_response(
        &self,
        request_id: [u8; TRUNCATED_HASH_LEN],
        data: Value,
    ) -> RnsResult<LinkMessage> {
        let packed = pack(&Value::Array(vec![
            Value::Binary(request_id.to_vec()),
            data,
        ]))?;
        Ok(match self.small_packet(Context::Response, &packed)? {
            Some(packet) => LinkMessage::Packet(packet),
            None => LinkMessage::Resource(packed),
        })
    }

    /// Decodes a Link `RESPONSE` payload into `(request_id, data)`.
    pub fn decode_response(raw_packed: &[u8]) -> RnsResult<([u8; TRUNCATED_HASH_LEN], Value)> {
        let bad = || RnsError::Wire("malformed link response".into());
        let value: Value = rmp_serde::from_slice(raw_packed).map_err(|_| bad())?;
        let Value::Array(fields) = value else {
            return Err(bad());
        };
        let [request_id, data] = <[Value; 2]>::try_from(fields).map_err(|_| bad())?;
        let request_id = request_id
            .as_slice()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(bad)?;
        Ok((request_id, data))
    }

    /// Encrypts `packed` into a single packet, or returns `None` if it is too long.
    fn small_packet(&self, context: Context, packed: &[u8]) -> RnsResult<Option<Packet>> {
        if packed.len() > LINK_MDU {
            return Ok(None);
        }
        Ok(Some(Packet::new_header1(
            DestinationType::Link,
            PacketType::Data,
            self.link_id,
            context,
            self.encrypt(packed)?,
        )))
    }
}

/// A Link request or response, ready to transmit.
#[derive(Debug, Clone)]
pub enum LinkMessage {
    /// Fits a single packet.
    Packet(Packet),
    /// Has to be sent as a `Resource` carrying these bytes.
    Resource(Vec<u8>),
}

/// An encoded Link request and the id its response will carry.
#[derive(Debug, Clone)]
pub struct EncodedRequest {
    /// Id that the response will refer to.
    pub request_id: [u8; TRUNCATED_HASH_LEN],
    /// The request itself.
    pub body: LinkMessage,
}

fn pack(value: &Value) -> RnsResult<Vec<u8>> {
    rmp_serde::to_vec(value)
        .map_err(|e| RnsError::Wire(format!("failed to encode link message: {e}")))
}

/// The message a link proof signs: it binds the responder's ephemeral key to
/// the long-term signing key of the destination the initiator asked for.
fn proof_message(
    link_id: &[u8; TRUNCATED_HASH_LEN],
    resp_eph_x25519: &[u8; 32],
    destination_ed25519: &[u8; 32],
    signalling: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(TRUNCATED_HASH_LEN + 64 + signalling.len());
    out.extend_from_slice(link_id);
    out.extend_from_slice(resp_eph_x25519);
    out.extend_from_slice(destination_ed25519);
    out.extend_from_slice(signalling);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rns::crypto::destination_hash;

    #[test]
    fn link_handshake_identify_and_encrypt() {
        let server_id = Identity::generate().unwrap();
        let client_id = Identity::generate().unwrap();
        let dest = destination_hash(
            "net_file_transfer",
            &["transfer"],
            &server_id.identity_hash(),
        );

        let (mut client_link, req_pkt) =
            Link::initiate(dest, server_id.public_identity().clone()).unwrap();
        let (mut server_link, proof_pkt) = Link::accept_request(&server_id, &req_pkt).unwrap();
        let rtt_pkt = client_link.handle_lrproof(&proof_pkt).unwrap();
        server_link.handle_lrrtt(&rtt_pkt).unwrap();

        assert_eq!(client_link.state, LinkState::Active);
        assert_eq!(server_link.state, LinkState::Active);
        assert_eq!(client_link.link_id, server_link.link_id);

        let ct = client_link.encrypt(b"secret payload").unwrap();
        assert_eq!(server_link.decrypt(&ct).unwrap(), b"secret payload");

        let ident_pkt = client_link.build_identify(&client_id).unwrap();
        let proved = server_link.handle_identify(&ident_pkt).unwrap();
        assert_eq!(proved.identity_hash(), client_id.identity_hash());
    }

    fn established() -> (Link, Link) {
        let server_id = Identity::generate().unwrap();
        let (mut client, req) =
            Link::initiate([7; 16], server_id.public_identity().clone()).unwrap();
        let (mut server, proof) = Link::accept_request(&server_id, &req).unwrap();
        let rtt = client.handle_lrproof(&proof).unwrap();
        server.handle_lrrtt(&rtt).unwrap();
        (client, server)
    }

    #[test]
    fn link_request_response_round_trip() {
        let (client, server) = established();
        let request = client.encode_request("file_offer", "hello".into()).unwrap();
        let LinkMessage::Packet(pkt) = &request.body else {
            unreachable!("a short request fits one packet");
        };
        // The reference identifies such a request by the hash of its packet.
        assert_eq!(request.request_id, pkt.truncated_hash());
        let plain = server.decrypt(&pkt.data).unwrap();
        let (path_hash, data) = Link::decode_request(&plain).unwrap();
        assert_eq!(path_hash, Link::path_hash("file_offer"));
        assert_eq!(data, Value::from("hello"));

        let response = server.encode_response(request.request_id, true.into());
        let LinkMessage::Packet(pkt) = response.unwrap() else {
            unreachable!("a short response fits one packet");
        };
        let plain = client.decrypt(&pkt.data).unwrap();
        assert_eq!(
            Link::decode_response(&plain).unwrap(),
            (request.request_id, true.into())
        );
    }

    #[test]
    fn long_request_becomes_a_resource_identified_by_its_payload() {
        let (client, _) = established();
        let request = client
            .encode_request("file_offer", "x".repeat(1000).into())
            .unwrap();
        let LinkMessage::Resource(packed) = &request.body else {
            unreachable!("a long request needs a resource");
        };
        assert_eq!(request.request_id, truncated_hash(packed));
    }

    #[test]
    fn hashes_and_ids_are_encoded_as_msgpack_binary() {
        let (client, _) = established();
        let request = client
            .encode_request("file_offer", "x".repeat(1000).into())
            .unwrap();
        let LinkMessage::Resource(packed) = &request.body else {
            unreachable!("a long request needs a resource");
        };
        // fixarray(3), float64, then bin8 of length 16: not an array of integers.
        assert_eq!(packed.first(), Some(&0x93));
        assert_eq!(packed.get(10..12), Some(&[0xC4, 16][..]));
    }

    #[test]
    fn larger_offered_mtu_is_answered_with_ours() {
        let server_id = Identity::generate().unwrap();
        let (mut client, mut req) =
            Link::initiate([7; 16], server_id.public_identity().clone()).unwrap();
        let start = req.data.len() - LINK_SIGNALLING_LEN;
        req.data.truncate(start);
        req.data.extend_from_slice(&[0x24, 0x00, 0x00]); // 262144, as sent over TCP
        let (_, proof) = Link::accept_request(&server_id, &req).unwrap();
        assert!(proof.data.ends_with(&DEFAULT_SIGNALLING_BYTES));
        client.handle_lrproof(&proof).unwrap();
    }

    #[test]
    fn proof_from_another_identity_is_rejected() {
        let server_id = Identity::generate().unwrap();
        let attacker = Identity::generate().unwrap();
        let (mut client, req) =
            Link::initiate([7; 16], server_id.public_identity().clone()).unwrap();
        let (_, proof) = Link::accept_request(&attacker, &req).unwrap();
        assert!(client.handle_lrproof(&proof).is_err());
        assert_eq!(client.state, LinkState::Pending);
    }

    #[test]
    fn only_the_peer_can_close_a_link() {
        let (mut client, server) = established();
        let mut forged = client.build_keepalive();
        forged.context = Context::LinkClose;
        forged.data = server.link_id.to_vec();
        assert!(!server.verify_close(&forged));
        assert!(server.verify_close(&client.close().unwrap()));
    }

    #[test]
    fn bogus_reported_rtt_is_contained() {
        for reported in [f64::NAN, f64::INFINITY, -5.0, 1e300] {
            let server_id = Identity::generate().unwrap();
            let (mut client, req) =
                Link::initiate([7; 16], server_id.public_identity().clone()).unwrap();
            let (mut server, proof) = Link::accept_request(&server_id, &req).unwrap();
            let mut pkt = client.handle_lrproof(&proof).unwrap();
            let plain = rmp_serde::to_vec(&reported).unwrap();
            pkt.data = client.encrypt(&plain).unwrap();
            server.handle_lrrtt(&pkt).unwrap();
            let rtt = server.rtt.unwrap();
            assert!(
                (0.0..=MAX_RTT_SECS + 1.0).contains(&rtt),
                "{reported}: {rtt}"
            );
        }
    }
}
