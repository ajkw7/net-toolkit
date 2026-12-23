//! Bluetooth Classic Serial Port Profile (SPP, UUID `0x1101`) and
//! minimal SDP (`PSM_SDP = 0x0001`) service-record PDU helpers layered
//! directly on top of [`crate::rfcomm::RfcommSession`].

use crate::error::{CodecError, SerialDriverError};
use crate::rfcomm::{RfcommSession, RpnSettings, is_valid_server_channel};
use std::io::{Read, Write};

/// L2CAP PSM reserved for the Service Discovery Protocol (SDP).
pub const PSM_SDP: u16 = 0x0001;
/// 16-bit Bluetooth SIG UUID for the Serial Port Profile (SPP).
pub const UUID_SPP: u16 = 0x1101;
/// 16-bit UUID for RFCOMM protocol descriptor.
pub const UUID_RFCOMM: u16 = 0x0003;
/// 16-bit UUID for L2CAP protocol descriptor.
pub const UUID_L2CAP: u16 = 0x0100;

const SDP_SERVICE_SEARCH_ATTR_REQ: u8 = 0x06;
const SDP_SERVICE_SEARCH_ATTR_RSP: u8 = 0x07;
const ATTR_SERVICE_CLASS_ID_LIST: u16 = 0x0001;
const ATTR_PROTOCOL_DESCRIPTOR_LIST: u16 = 0x0004;

/// Parsed SPP service record returned by SDP discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SppServiceRecord {
    /// 16-bit service class UUID (`0x1101` for SPP).
    pub service_uuid: u16,
    /// RFCOMM server channel number (`1..=30`).
    pub rfcomm_channel: u8,
}

/// Encodes an SDP `ServiceSearchAttributeRequest` PDU for `UUID_SPP`.
#[must_use]
pub fn encode_spp_sdp_request(transaction_id: u16) -> Vec<u8> {
    // Search pattern: DES [ UUID16(0x1101) ]
    // Max attr byte count: 0x0100
    // Attribute ID list: DES [ uint16(0x0001), uint16(0x0004) ]
    // Continuation state: 0x00
    let params: [u8; 16] = [
        0x35,
        0x03,
        0x19,
        (UUID_SPP >> 8) as u8,
        UUID_SPP as u8,
        0x01,
        0x00,
        0x35,
        0x06,
        0x09,
        (ATTR_SERVICE_CLASS_ID_LIST >> 8) as u8,
        ATTR_SERVICE_CLASS_ID_LIST as u8,
        0x09,
        (ATTR_PROTOCOL_DESCRIPTOR_LIST >> 8) as u8,
        ATTR_PROTOCOL_DESCRIPTOR_LIST as u8,
        0x00,
    ];
    let mut out = Vec::with_capacity(5 + params.len());
    out.push(SDP_SERVICE_SEARCH_ATTR_REQ);
    out.extend_from_slice(&transaction_id.to_be_bytes());
    out.extend_from_slice(&(params.len() as u16).to_be_bytes());
    out.extend_from_slice(&params);
    out
}

/// Encodes an SDP `ServiceSearchAttributeResponse` advertising an SPP record
/// on `rfcomm_channel` (`1..=30`).
///
/// # Errors
/// Returns [`CodecError::InvalidHeader`] if `rfcomm_channel` is outside `1..=30`.
pub fn encode_spp_sdp_response(
    transaction_id: u16,
    rfcomm_channel: u8,
) -> Result<Vec<u8>, CodecError> {
    if !is_valid_server_channel(rfcomm_channel) {
        return Err(CodecError::InvalidHeader(format!(
            "invalid RFCOMM server channel {rfcomm_channel}; expected 1..=30"
        )));
    }
    // AttributeList: DES [
    //   uint16(0x0001), DES [ UUID16(0x1101) ],
    //   uint16(0x0004), DES [ DES [ UUID16(0x0100) ], DES [ UUID16(0x0003), uint8(channel) ] ]
    // ]
    let attr_list: [u8; 24] = [
        0x35,
        0x16,
        0x09,
        0x00,
        0x01,
        0x35,
        0x03,
        0x19,
        (UUID_SPP >> 8) as u8,
        UUID_SPP as u8,
        0x09,
        0x00,
        0x04,
        0x35,
        0x0C,
        0x35,
        0x03,
        0x19,
        (UUID_L2CAP >> 8) as u8,
        UUID_L2CAP as u8,
        0x35,
        0x05,
        0x19,
        (UUID_RFCOMM >> 8) as u8,
    ];
    let mut list_buf = Vec::with_capacity(attr_list.len() + 3);
    list_buf.extend_from_slice(&attr_list);
    list_buf.push(UUID_RFCOMM as u8);
    list_buf.push(0x08); // uint8
    list_buf.push(rfcomm_channel);
    let total_list_len = list_buf.len();
    let param_len = 2 + total_list_len + 1;

    let mut out = Vec::with_capacity(5 + param_len);
    out.push(SDP_SERVICE_SEARCH_ATTR_RSP);
    out.extend_from_slice(&transaction_id.to_be_bytes());
    out.extend_from_slice(&(param_len as u16).to_be_bytes());
    out.extend_from_slice(&(total_list_len as u16).to_be_bytes());
    out.extend_from_slice(&list_buf);
    out.push(0x00); // no continuation state
    Ok(out)
}

/// Parses an SDP `ServiceSearchAttributeResponse` for an SPP RFCOMM channel.
///
/// # Errors
/// Returns [`CodecError::Truncated`] or [`CodecError::InvalidHeader`].
pub fn parse_spp_sdp_response(pdu: &[u8]) -> Result<SppServiceRecord, CodecError> {
    if pdu.len() < 7 {
        return Err(CodecError::Truncated);
    }
    if pdu.first().copied() != Some(SDP_SERVICE_SEARCH_ATTR_RSP) {
        return Err(CodecError::InvalidHeader(
            "not an SDP ServiceSearchAttributeResponse".into(),
        ));
    }
    let (Some(&p3), Some(&p4)) = (pdu.get(3), pdu.get(4)) else {
        return Err(CodecError::Truncated);
    };
    let param_len = u16::from_be_bytes([p3, p4]) as usize;
    let params = pdu.get(5..5 + param_len).ok_or(CodecError::Truncated)?;
    let list_len = u16::from_be_bytes([
        *params.first().ok_or(CodecError::Truncated)?,
        *params.get(1).ok_or(CodecError::Truncated)?,
    ]) as usize;
    let list = params.get(2..2 + list_len).ok_or(CodecError::Truncated)?;

    let spp_pat = [0x19, (UUID_SPP >> 8) as u8, UUID_SPP as u8];
    let has_spp = list.windows(3).any(|w| w == spp_pat);
    if !has_spp {
        return Err(CodecError::InvalidHeader(
            "SDP response does not advertise SPP UUID 0x1101".into(),
        ));
    }
    let rfcomm_pat = [0x19, (UUID_RFCOMM >> 8) as u8, UUID_RFCOMM as u8, 0x08];
    let channel = list
        .windows(5)
        .find_map(|w| {
            (w.get(..4) == Some(rfcomm_pat.as_slice()))
                .then(|| w.get(4).copied())
                .flatten()
        })
        .ok_or_else(|| {
            CodecError::InvalidHeader("missing RFCOMM channel in SDP response".into())
        })?;
    if !is_valid_server_channel(channel) {
        return Err(CodecError::InvalidHeader(format!(
            "invalid RFCOMM channel {channel} in SDP response"
        )));
    }
    Ok(SppServiceRecord {
        service_uuid: UUID_SPP,
        rfcomm_channel: channel,
    })
}

/// High-level Bluetooth Classic Serial Port Profile channel backed by RFCOMM.
pub struct SppChannel<'a, T: Read + Write> {
    session: RfcommSession<'a, T>,
    server_channel: u8,
    max_chunk: usize,
    rx_buf: Vec<u8>,
}

impl<'a, T: Read + Write> SppChannel<'a, T> {
    /// Wraps an already-open RFCOMM session and opens `server_channel`.
    ///
    /// # Errors
    /// Returns [`SerialDriverError`] if opening the RFCOMM DLC fails.
    pub fn open(
        mut session: RfcommSession<'a, T>,
        server_channel: u8,
        max_chunk: usize,
    ) -> Result<Self, SerialDriverError> {
        session.open_channel(server_channel)?;
        Ok(Self {
            session,
            server_channel,
            max_chunk: max_chunk.max(1),
            rx_buf: Vec::new(),
        })
    }

    /// Accepts an incoming SPP connection on the peer-requested server channel.
    ///
    /// # Errors
    /// Returns [`SerialDriverError`] if accepting the RFCOMM DLC fails.
    pub fn accept(
        mut session: RfcommSession<'a, T>,
        max_chunk: usize,
    ) -> Result<Self, SerialDriverError> {
        let server_channel = session.accept_channel()?;
        Ok(Self {
            session,
            server_channel,
            max_chunk: max_chunk.max(1),
            rx_buf: Vec::new(),
        })
    }

    /// Server channel number bound to this SPP stream.
    #[must_use]
    pub const fn server_channel(&self) -> u8 {
        self.server_channel
    }

    /// Writes `data` in chunks no larger than the configured RFCOMM payload MTU.
    ///
    /// # Errors
    /// Returns [`SerialDriverError`] if any chunk fails to send.
    pub fn write_all(&mut self, data: &[u8]) -> Result<(), SerialDriverError> {
        for chunk in data.chunks(self.max_chunk) {
            self.session.send(self.server_channel, chunk)?;
        }
        Ok(())
    }

    /// Reads the next available SPP payload chunk (returning buffered bytes first).
    ///
    /// # Errors
    /// Returns [`SerialDriverError`] on transport failure.
    pub fn read_chunk(&mut self) -> Result<Vec<u8>, SerialDriverError> {
        if !self.rx_buf.is_empty() {
            return Ok(std::mem::take(&mut self.rx_buf));
        }
        self.session.recv(self.server_channel)
    }

    /// Applies virtual serial line settings (baud/data bits/parity/flow control).
    ///
    /// # Errors
    /// Returns [`SerialDriverError`] on RFCOMM RPN negotiation failure.
    pub fn set_line_settings(
        &mut self,
        settings: RpnSettings,
    ) -> Result<RpnSettings, SerialDriverError> {
        self.session.set_rpn(self.server_channel, settings)
    }

    /// Gracefully closes the SPP channel and underlying RFCOMM session.
    ///
    /// # Errors
    /// Returns [`SerialDriverError`] if disconnect signaling fails.
    pub fn close(mut self) -> Result<(), SerialDriverError> {
        self.session.close_channel(self.server_channel)?;
        self.session.close()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spp_sdp_request_and_response_round_trip() {
        let req = encode_spp_sdp_request(0x0042);
        assert_eq!(req.first().copied(), Some(SDP_SERVICE_SEARCH_ATTR_REQ));
        assert_eq!(req.get(1..3), Some(&[0x00, 0x42][..]));

        let rsp = encode_spp_sdp_response(0x0042, 7).unwrap();
        let rec = parse_spp_sdp_response(&rsp).unwrap();
        assert_eq!(
            rec,
            SppServiceRecord {
                service_uuid: UUID_SPP,
                rfcomm_channel: 7,
            }
        );
    }

    #[test]
    fn spp_sdp_rejects_invalid_channel_and_truncated_pdu() {
        assert!(encode_spp_sdp_response(1, 0).is_err());
        assert!(encode_spp_sdp_response(1, 31).is_err());
        assert!(parse_spp_sdp_response(&[SDP_SERVICE_SEARCH_ATTR_RSP, 0, 1]).is_err());
    }
}
