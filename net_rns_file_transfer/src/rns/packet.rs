//! Reticulum wire packet parser and serializer (`HEADER_1` and `HEADER_2`).

use crate::rns::crypto::{sha256, truncated_hash};
use crate::rns::{
    HEADER_MAXSIZE, HEADER_MINSIZE, LINK_SIGNALLING_LEN, MTU, RnsError, RnsResult,
    TRUNCATED_HASH_LEN,
};

/// Wire header format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HeaderType {
    /// 19-byte header: no `transport_id`.
    Header1 = 0,
    /// 35-byte header: includes 16-byte `transport_id`.
    Header2 = 1,
}

/// Transport mode flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TransportType {
    /// Broadcast packet (unrouted).
    Broadcast = 0,
    /// Transport-routed packet.
    Transport = 1,
}

/// Destination type field in packet flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DestinationType {
    /// Single-identity destination.
    Single = 0,
    /// Shared-key group destination.
    Group = 1,
    /// Unencrypted plain destination.
    Plain = 2,
    /// Active encrypted link destination.
    Link = 3,
}

/// Packet type field in packet flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PacketType {
    /// Application or link data.
    Data = 0,
    /// Destination announce.
    Announce = 1,
    /// Link establishment request.
    LinkRequest = 2,
    /// Delivery or link proof.
    Proof = 3,
}

/// Reticulum packet context byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Context {
    /// Generic data or announce.
    None = 0x00,
    /// Resource data part.
    Resource = 0x01,
    /// Resource advertisement.
    ResourceAdv = 0x02,
    /// Resource part request.
    ResourceReq = 0x03,
    /// Resource hashmap update.
    ResourceHmu = 0x04,
    /// Resource proof.
    ResourcePrf = 0x05,
    /// Resource initiator cancel.
    ResourceIcl = 0x06,
    /// Resource receiver cancel.
    ResourceRcl = 0x07,
    /// Request to repeat a packet from its receiver's cache.
    CacheRequest = 0x08,
    /// Link request payload.
    Request = 0x09,
    /// Link response payload.
    Response = 0x0A,
    /// Path response announce.
    PathResponse = 0x0B,
    /// Link keepalive.
    Keepalive = 0xFA,
    /// Link initiator identity proof.
    LinkIdentify = 0xFB,
    /// Link teardown.
    LinkClose = 0xFC,
    /// Link packet proof.
    LinkProof = 0xFD,
    /// Link round-trip time measurement.
    LrRtt = 0xFE,
    /// Link request proof.
    LrProof = 0xFF,
}

impl Context {
    /// Parses a raw context byte. Unknown values map to `Err`.
    pub fn from_u8(byte: u8) -> RnsResult<Self> {
        match byte {
            0x00 => Ok(Self::None),
            0x01 => Ok(Self::Resource),
            0x02 => Ok(Self::ResourceAdv),
            0x03 => Ok(Self::ResourceReq),
            0x04 => Ok(Self::ResourceHmu),
            0x05 => Ok(Self::ResourcePrf),
            0x06 => Ok(Self::ResourceIcl),
            0x07 => Ok(Self::ResourceRcl),
            0x08 => Ok(Self::CacheRequest),
            0x09 => Ok(Self::Request),
            0x0A => Ok(Self::Response),
            0x0B => Ok(Self::PathResponse),
            0xFA => Ok(Self::Keepalive),
            0xFB => Ok(Self::LinkIdentify),
            0xFC => Ok(Self::LinkClose),
            0xFD => Ok(Self::LinkProof),
            0xFE => Ok(Self::LrRtt),
            0xFF => Ok(Self::LrProof),
            other => Err(RnsError::Wire(format!(
                "unknown packet context 0x{other:02x}"
            ))),
        }
    }
}

/// Parsed or constructible Reticulum wire packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    /// Header format (`HEADER_1` or `HEADER_2`).
    pub header_type: HeaderType,
    /// Context flag bit (e.g. ratchet present on `ANNOUNCE`).
    pub context_flag: bool,
    /// Transport mode bit.
    pub transport_type: TransportType,
    /// Destination type.
    pub destination_type: DestinationType,
    /// Packet type.
    pub packet_type: PacketType,
    /// Hop count.
    pub hops: u8,
    /// Optional 16-byte transport relay ID (present iff `HeaderType::Header2`).
    pub transport_id: Option<[u8; TRUNCATED_HASH_LEN]>,
    /// 16-byte destination or link hash.
    pub dest_hash: [u8; TRUNCATED_HASH_LEN],
    /// Packet context byte.
    pub context: Context,
    /// Packet payload bytes.
    pub data: Vec<u8>,
}

impl Packet {
    /// Builds a standard `HEADER_1` broadcast packet.
    pub fn new_header1(
        destination_type: DestinationType,
        packet_type: PacketType,
        dest_hash: [u8; TRUNCATED_HASH_LEN],
        context: Context,
        data: Vec<u8>,
    ) -> Self {
        Self {
            header_type: HeaderType::Header1,
            context_flag: false,
            transport_type: TransportType::Broadcast,
            destination_type,
            packet_type,
            hops: 0,
            transport_id: None,
            dest_hash,
            context,
            data,
        }
    }

    /// Computes the packed flags byte.
    pub fn flags_byte(&self) -> u8 {
        ((self.header_type as u8) << 6)
            | (u8::from(self.context_flag) << 5)
            | ((self.transport_type as u8) << 4)
            | ((self.destination_type as u8) << 2)
            | (self.packet_type as u8)
    }

    /// Serializes this packet to wire bytes.
    pub fn to_bytes(&self) -> RnsResult<Vec<u8>> {
        let header_len = match self.header_type {
            HeaderType::Header1 => HEADER_MINSIZE,
            HeaderType::Header2 => HEADER_MAXSIZE,
        };
        let total_len = header_len + self.data.len();
        if total_len > MTU {
            return Err(RnsError::Limit(format!(
                "packet length {total_len} exceeds MTU {MTU}"
            )));
        }

        let mut out = Vec::with_capacity(total_len);
        out.push(self.flags_byte());
        out.push(self.hops);
        if self.header_type == HeaderType::Header2 {
            let tid = self
                .transport_id
                .ok_or_else(|| RnsError::Wire("HEADER_2 packet missing transport_id".into()))?;
            out.extend_from_slice(&tid);
        }
        out.extend_from_slice(&self.dest_hash);
        out.push(self.context as u8);
        out.extend_from_slice(&self.data);
        Ok(out)
    }

    /// Parses a Reticulum packet from raw wire bytes.
    pub fn from_bytes(raw: &[u8]) -> RnsResult<Self> {
        if raw.len() < HEADER_MINSIZE {
            return Err(RnsError::Wire("packet shorter than minimum header".into()));
        }
        if raw.len() > MTU {
            return Err(RnsError::Limit(format!(
                "packet length {} exceeds MTU {MTU}",
                raw.len()
            )));
        }

        let flags = raw
            .first()
            .copied()
            .ok_or_else(|| RnsError::Wire("missing flags".into()))?;
        let hops = raw
            .get(1)
            .copied()
            .ok_or_else(|| RnsError::Wire("missing hops".into()))?;

        let header_type = if (flags & 0x40) != 0 {
            HeaderType::Header2
        } else {
            HeaderType::Header1
        };
        let context_flag = (flags & 0x20) != 0;
        let transport_type = if (flags & 0x10) != 0 {
            TransportType::Transport
        } else {
            TransportType::Broadcast
        };
        let destination_type = match (flags & 0x0C) >> 2 {
            0 => DestinationType::Single,
            1 => DestinationType::Group,
            2 => DestinationType::Plain,
            _ => DestinationType::Link,
        };
        let packet_type = match flags & 0x03 {
            0 => PacketType::Data,
            1 => PacketType::Announce,
            2 => PacketType::LinkRequest,
            _ => PacketType::Proof,
        };

        let (transport_id, dest_start) = if header_type == HeaderType::Header2 {
            if raw.len() < HEADER_MAXSIZE {
                return Err(RnsError::Wire("HEADER_2 packet truncated".into()));
            }
            let mut tid = [0u8; TRUNCATED_HASH_LEN];
            tid.copy_from_slice(
                raw.get(2..18)
                    .ok_or_else(|| RnsError::Wire("missing transport_id".into()))?,
            );
            (Some(tid), 18)
        } else {
            (None, 2)
        };

        let dest_end = dest_start + TRUNCATED_HASH_LEN;
        let mut dest_hash = [0u8; TRUNCATED_HASH_LEN];
        dest_hash.copy_from_slice(
            raw.get(dest_start..dest_end)
                .ok_or_else(|| RnsError::Wire("missing dest_hash".into()))?,
        );
        let ctx_byte = raw
            .get(dest_end)
            .copied()
            .ok_or_else(|| RnsError::Wire("missing context byte".into()))?;
        let context = Context::from_u8(ctx_byte)?;
        let data = raw
            .get(dest_end + 1..)
            .ok_or_else(|| RnsError::Wire("missing payload slice".into()))?
            .to_vec();

        Ok(Self {
            header_type,
            context_flag,
            transport_type,
            destination_type,
            packet_type,
            hops,
            transport_id,
            dest_hash,
            context,
            data,
        })
    }

    /// Computes the Reticulum hashable part of this packet.
    ///
    /// For `LINKREQUEST` packets, the trailing 3-byte signalling trailer is
    /// excluded so both endpoints derive the same `link_id`.
    pub fn hashable_part(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + TRUNCATED_HASH_LEN + 1 + self.data.len());
        out.push(self.flags_byte() & 0x0F);
        out.extend_from_slice(&self.dest_hash);
        out.push(self.context as u8);
        if self.packet_type == PacketType::LinkRequest
            && self.data.len() == crate::rns::PUBLIC_KEY_LEN + LINK_SIGNALLING_LEN
        {
            if let Some(trimmed) = self.data.get(..crate::rns::PUBLIC_KEY_LEN) {
                out.extend_from_slice(trimmed);
            }
        } else {
            out.extend_from_slice(&self.data);
        }
        out
    }

    /// Computes the full SHA-256 hash of this packet.
    pub fn full_hash(&self) -> [u8; 32] {
        sha256(&self.hashable_part())
    }

    /// Computes the 16-byte truncated SHA-256 hash of this packet.
    pub fn truncated_hash(&self) -> [u8; TRUNCATED_HASH_LEN] {
        truncated_hash(&self.hashable_part())
    }
}

/// Fuzzing entrypoint for wire packet parsing.
#[cfg(fuzzing)]
pub fn fuzz_parse_packet(raw: &[u8]) {
    let _ = Packet::from_bytes(raw);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header1_and_header2_round_trip() {
        let dest = [0xAA; TRUNCATED_HASH_LEN];
        let tid = [0xBB; TRUNCATED_HASH_LEN];

        let p1 = Packet::new_header1(
            DestinationType::Single,
            PacketType::Data,
            dest,
            Context::None,
            b"hello".to_vec(),
        );
        let raw1 = p1.to_bytes().unwrap();
        let dec1 = Packet::from_bytes(&raw1).unwrap();
        assert_eq!(p1, dec1);

        let mut p2 = p1.clone();
        p2.header_type = HeaderType::Header2;
        p2.transport_type = TransportType::Transport;
        p2.transport_id = Some(tid);
        p2.hops = 3;
        let raw2 = p2.to_bytes().unwrap();
        let dec2 = Packet::from_bytes(&raw2).unwrap();
        assert_eq!(p2, dec2);
        assert_eq!(p1.truncated_hash(), p2.truncated_hash());
    }

    #[test]
    fn linkrequest_hash_strips_signalling_trailer() {
        let dest = [0x11; TRUNCATED_HASH_LEN];
        let mut data = vec![0x42; 64];
        data.extend_from_slice(&[0x01, 0x02, 0x03]);
        let p_with_sig = Packet::new_header1(
            DestinationType::Single,
            PacketType::LinkRequest,
            dest,
            Context::None,
            data,
        );
        let p_no_sig = Packet::new_header1(
            DestinationType::Single,
            PacketType::LinkRequest,
            dest,
            Context::None,
            vec![0x42; 64],
        );
        assert_eq!(p_with_sig.truncated_hash(), p_no_sig.truncated_hash());
    }

    #[test]
    fn rejects_truncated_and_oversized_packets() {
        assert!(Packet::from_bytes(&[0u8; 5]).is_err());
        assert!(Packet::from_bytes(&[0u8; MTU + 1]).is_err());
    }
}
