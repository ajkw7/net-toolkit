//! L2CAP Basic mode (BR/EDR classic ACL-U): connection-oriented channel
//! signaling (Connection/Configuration/Disconnection Request-Response)
//! over an established [`crate::hci::HciController`] ACL link. Enough to
//! bring up one dynamic channel per ACL connection — what
//! [`crate::rfcomm`] runs on — not the full signaling command set (no
//! Echo, Information, or enhanced-mode/ECBFC negotiation).
//!
//! Verified against the Linux kernel's own Bluetooth stack —
//! `include/net/bluetooth/l2cap.h` for every struct/constant referenced
//! below (`l2cap_hdr`, `l2cap_cmd_hdr`, `l2cap_conn_req`,
//! `l2cap_conn_rsp`, `l2cap_conf_req`, `l2cap_conf_rsp`,
//! `l2cap_conf_opt`, `l2cap_disconn_req`/`_rsp`, the signaling command
//! codes, result/reason codes, `L2CAP_PSM_RFCOMM`,
//! `L2CAP_DEFAULT_MTU`/`L2CAP_DEFAULT_MIN_MTU`), plus
//! `net/bluetooth/l2cap_core.c` (`l2cap_add_conf_opt`,
//! `cmd_reject_invalid_cid`) confirming the option-encoding and
//! command-reject builders actually match the header's documented
//! layout.

use std::io::{Read, Write};

use crate::error::SerialDriverError;
use crate::hci::HciController;

const CID_SIGNALING: u16 = 0x0001;
const CID_DYN_START: u16 = 0x0040;

const CODE_COMMAND_REJECT: u8 = 0x01;
const CODE_CONNECTION_REQUEST: u8 = 0x02;
const CODE_CONNECTION_RESPONSE: u8 = 0x03;
const CODE_CONFIGURATION_REQUEST: u8 = 0x04;
const CODE_CONFIGURATION_RESPONSE: u8 = 0x05;
const CODE_DISCONNECTION_REQUEST: u8 = 0x06;
const CODE_DISCONNECTION_RESPONSE: u8 = 0x07;

const CONN_RESULT_SUCCESS: u16 = 0x0000;
const CONN_RESULT_PENDING: u16 = 0x0001;

const CONF_RESULT_SUCCESS: u16 = 0x0000;

const CONF_OPT_MTU: u8 = 0x01;

/// RFCOMM's well-known PSM (`L2CAP_PSM_RFCOMM`, l2cap.h) — hardcoded in
/// the kernel's own L2CAP header, not merely a SIG-assigned-numbers
/// convention this crate assumes.
pub const PSM_RFCOMM: u16 = 0x0003;

/// `L2CAP_DEFAULT_MTU` (l2cap.h) — what a Configuration Request's MTU
/// option is assumed to mean if the peer omits the option entirely, and
/// what this crate always sends in its own Configuration Request.
pub const DEFAULT_MTU: u16 = 672;

/// `L2CAP_DEFAULT_MIN_MTU` (l2cap.h) — a peer advertising less than this
/// is a protocol violation this crate rejects rather than silently
/// accepting a channel too small for any real payload.
const MIN_MTU: u16 = 48;

/// Bounds every signaling wait loop in this module (matching an
/// individual signaling exchange to its expected response, skipping
/// unrelated commands) so a peer sending well-formed but irrelevant
/// signaling traffic forever can't hang a caller indefinitely.
const MAX_SIGNALING_ROUNDS: u32 = 64;

/// Bounds how many TLV configuration options [`parse_mtu_option`] scans
/// before giving up, so a malformed or adversarial options list can't
/// loop forever.
const MAX_CONFIG_OPTIONS: u32 = 32;

fn next_ident(ident: &mut u8) -> u8 {
    // Identifier 0 is reserved (l2cap.h's signaling commands never use
    // it); cycle through the rest.
    *ident = if *ident == 0 || *ident == u8::MAX {
        1
    } else {
        *ident + 1
    };
    *ident
}

fn read_pdu<T: Read + Write>(
    hci: &mut HciController<T>,
    acl_handle: u16,
) -> Result<(u16, Vec<u8>), SerialDriverError> {
    let raw = hci.read_l2cap_pdu(acl_handle)?;
    let Some(cid_bytes) = raw.get(2..4) else {
        return Err(SerialDriverError::Malformed(
            "L2CAP PDU shorter than its own header".into(),
        ));
    };
    let cid = u16::from_le_bytes(
        cid_bytes
            .try_into()
            .expect("range of width 2, checked above"),
    );
    Ok((cid, raw.get(4..).unwrap_or(&[]).to_vec()))
}

fn send_pdu<T: Read + Write>(
    hci: &mut HciController<T>,
    acl_handle: u16,
    cid: u16,
    payload: &[u8],
) -> Result<(), SerialDriverError> {
    let len: u16 = payload.len().try_into().map_err(|_| {
        SerialDriverError::Malformed("L2CAP payload exceeds the 16-bit Length field".into())
    })?;
    let mut pdu = Vec::with_capacity(4 + payload.len());
    pdu.extend_from_slice(&len.to_le_bytes());
    pdu.extend_from_slice(&cid.to_le_bytes());
    pdu.extend_from_slice(payload);
    hci.send_acl_data(acl_handle, &pdu)
}

fn send_command<T: Read + Write>(
    hci: &mut HciController<T>,
    acl_handle: u16,
    code: u8,
    ident: u8,
    data: &[u8],
) -> Result<(), SerialDriverError> {
    let len: u16 = data.len().try_into().map_err(|_| {
        SerialDriverError::Malformed("L2CAP signaling data exceeds the 16-bit Length field".into())
    })?;
    let mut cmd = Vec::with_capacity(4 + data.len());
    cmd.push(code);
    cmd.push(ident);
    cmd.extend_from_slice(&len.to_le_bytes());
    cmd.extend_from_slice(data);
    send_pdu(hci, acl_handle, CID_SIGNALING, &cmd)
}

fn parse_command(payload: &[u8]) -> Option<(u8, u8, &[u8])> {
    let &code = payload.first()?;
    let &ident = payload.get(1)?;
    let len_bytes = payload.get(2..4)?;
    let len = usize::from(u16::from_le_bytes(len_bytes.try_into().ok()?));
    let data = payload.get(4..4 + len)?;
    Some((code, ident, data))
}

fn read_command<T: Read + Write>(
    hci: &mut HciController<T>,
    acl_handle: u16,
) -> Result<(u8, u8, Vec<u8>), SerialDriverError> {
    for _ in 0..MAX_SIGNALING_ROUNDS {
        let (cid, payload) = read_pdu(hci, acl_handle)?;
        if cid != CID_SIGNALING {
            continue;
        }
        let Some((code, ident, data)) = parse_command(&payload) else {
            continue;
        };
        return Ok((code, ident, data.to_vec()));
    }
    Err(SerialDriverError::Malformed(
        "too many non-signaling L2CAP PDUs".into(),
    ))
}

/// Scans a Configuration Request/Response's TLV option list
/// (`l2cap_conf_opt`: 1-byte type, 1-byte length, value) for the MTU
/// option (type `0x01`), returning its value if present.
fn parse_mtu_option(mut options: &[u8]) -> Option<u16> {
    for _ in 0..MAX_CONFIG_OPTIONS {
        if options.is_empty() {
            return None;
        }
        let &opt_type = options.first()?;
        let opt_len = usize::from(*options.get(1)?);
        let value = options.get(2..2 + opt_len)?;
        if opt_type == CONF_OPT_MTU {
            let mtu_bytes = value.get(0..2)?;
            return Some(u16::from_le_bytes(mtu_bytes.try_into().ok()?));
        }
        options = options.get(2 + opt_len..)?;
    }
    None
}

/// An established L2CAP Basic-mode dynamic channel: a signaling
/// handshake (Connection + Configuration) already completed, ready for
/// [`Self::send`]/[`Self::recv`].
pub struct L2capChannel<'a, T> {
    hci: &'a mut HciController<T>,
    acl_handle: u16,
    local_cid: u16,
    remote_cid: u16,
    peer_mtu: u16,
}

impl<'a, T: Read + Write> L2capChannel<'a, T> {
    /// Opens a channel to `psm` on an already-connected ACL link
    /// (client/initiator role): sends Connection Request, then runs the
    /// Configuration exchange in both directions.
    pub fn connect(
        hci: &'a mut HciController<T>,
        acl_handle: u16,
        psm: u16,
    ) -> Result<Self, SerialDriverError> {
        let local_cid = CID_DYN_START;
        let mut ident = 0u8;

        let conn_ident = next_ident(&mut ident);
        let mut req = Vec::with_capacity(4);
        req.extend_from_slice(&psm.to_le_bytes());
        req.extend_from_slice(&local_cid.to_le_bytes());
        send_command(hci, acl_handle, CODE_CONNECTION_REQUEST, conn_ident, &req)?;

        let remote_cid = await_connection_response(hci, acl_handle, conn_ident)?;

        let mut channel = Self {
            hci,
            acl_handle,
            local_cid,
            remote_cid,
            peer_mtu: DEFAULT_MTU,
        };
        channel.negotiate_configuration(&mut ident)?;
        Ok(channel)
    }

    /// Accepts an incoming channel request for `expected_psm` on an
    /// already-connected ACL link (server/acceptor role): waits for
    /// Connection Request, replies, then runs the Configuration exchange
    /// in both directions.
    pub fn accept(
        hci: &'a mut HciController<T>,
        acl_handle: u16,
        expected_psm: u16,
    ) -> Result<Self, SerialDriverError> {
        let local_cid = CID_DYN_START;
        let mut ident = 0u8;

        let (remote_cid, peer_ident) = await_connection_request(hci, acl_handle, expected_psm)?;

        let mut resp = Vec::with_capacity(8);
        resp.extend_from_slice(&local_cid.to_le_bytes());
        resp.extend_from_slice(&remote_cid.to_le_bytes());
        resp.extend_from_slice(&CONN_RESULT_SUCCESS.to_le_bytes());
        resp.extend_from_slice(&0u16.to_le_bytes()); // status: no further info
        send_command(hci, acl_handle, CODE_CONNECTION_RESPONSE, peer_ident, &resp)?;

        let mut channel = Self {
            hci,
            acl_handle,
            local_cid,
            remote_cid,
            peer_mtu: DEFAULT_MTU,
        };
        channel.negotiate_configuration(&mut ident)?;
        Ok(channel)
    }

    /// Runs both halves of the Configuration exchange: our own request
    /// (declaring [`DEFAULT_MTU`] as what we're willing to receive) and
    /// the peer's request (learning [`Self::peer_mtu`], what *they're*
    /// willing to receive and therefore the cap on [`Self::send`]).
    /// A real peer may interleave these in either order.
    fn negotiate_configuration(&mut self, ident: &mut u8) -> Result<(), SerialDriverError> {
        let our_ident = self.send_configuration_request(ident)?;

        let mut got_response = false;
        let mut sent_response = false;
        for _ in 0..MAX_SIGNALING_ROUNDS {
            if got_response && sent_response {
                return Ok(());
            }
            let (code, cmd_ident, data) = read_command(self.hci, self.acl_handle)?;
            match code {
                CODE_CONFIGURATION_RESPONSE if cmd_ident == our_ident => {
                    got_response |= self.handle_configuration_response(&data)?;
                }
                CODE_CONFIGURATION_REQUEST => {
                    sent_response |= self.handle_configuration_request(cmd_ident, &data)?;
                }
                CODE_COMMAND_REJECT if cmd_ident == our_ident => {
                    return Err(SerialDriverError::CommandFailed(
                        "peer rejected L2CAP Configuration Request".into(),
                    ));
                }
                _ => continue,
            }
        }
        Err(SerialDriverError::Malformed(
            "too many L2CAP signaling rounds negotiating configuration".into(),
        ))
    }

    /// Sends our own Configuration Request (declaring [`DEFAULT_MTU`]) and
    /// returns its identifier, so the caller can match the peer's response.
    fn send_configuration_request(&mut self, ident: &mut u8) -> Result<u8, SerialDriverError> {
        let our_ident = next_ident(ident);
        let mut req = Vec::with_capacity(8);
        req.extend_from_slice(&self.remote_cid.to_le_bytes());
        req.extend_from_slice(&0u16.to_le_bytes()); // flags: no continuation
        req.push(CONF_OPT_MTU);
        req.push(2);
        req.extend_from_slice(&DEFAULT_MTU.to_le_bytes());
        send_command(
            self.hci,
            self.acl_handle,
            CODE_CONFIGURATION_REQUEST,
            our_ident,
            &req,
        )?;
        Ok(our_ident)
    }

    /// Validates the peer's response to our Configuration Request. Returns
    /// whether it was well-formed enough to count as received.
    fn handle_configuration_response(&self, data: &[u8]) -> Result<bool, SerialDriverError> {
        let Some(result_bytes) = data.get(4..6) else {
            return Ok(false);
        };
        let result = u16::from_le_bytes(
            result_bytes
                .try_into()
                .expect("range of width 2, checked above"),
        );
        if result != CONF_RESULT_SUCCESS {
            return Err(SerialDriverError::CommandFailed(format!(
                "peer rejected L2CAP Configuration Request, result {result:#06x}"
            )));
        }
        Ok(true)
    }

    /// Handles the peer's own Configuration Request: learns
    /// [`Self::peer_mtu`] and replies. Returns whether a response was sent
    /// (`false` if this request was for a different channel).
    fn handle_configuration_request(
        &mut self,
        cmd_ident: u8,
        data: &[u8],
    ) -> Result<bool, SerialDriverError> {
        let Some(dcid_bytes) = data.get(0..2) else {
            return Ok(false);
        };
        let dcid = u16::from_le_bytes(
            dcid_bytes
                .try_into()
                .expect("range of width 2, checked above"),
        );
        if dcid != self.local_cid {
            return Ok(false); // some other channel's configuration, not ours
        }
        let mtu = parse_mtu_option(data.get(4..).unwrap_or(&[])).unwrap_or(DEFAULT_MTU);
        if mtu < MIN_MTU {
            return Err(SerialDriverError::Malformed(format!(
                "peer's L2CAP MTU {mtu} is below the spec minimum of {MIN_MTU}"
            )));
        }
        self.peer_mtu = mtu;

        let mut resp = Vec::with_capacity(6);
        resp.extend_from_slice(&self.local_cid.to_le_bytes());
        resp.extend_from_slice(&0u16.to_le_bytes());
        resp.extend_from_slice(&CONF_RESULT_SUCCESS.to_le_bytes());
        send_command(
            self.hci,
            self.acl_handle,
            CODE_CONFIGURATION_RESPONSE,
            cmd_ident,
            &resp,
        )?;
        Ok(true)
    }

    /// The peer's declared receive MTU — the largest payload
    /// [`Self::send`] will accept.
    pub fn peer_mtu(&self) -> u16 {
        self.peer_mtu
    }

    /// Sends one L2CAP SDU on this channel. Basic mode never segments a
    /// payload larger than the peer's MTU across multiple PDUs — it's
    /// simply rejected, matching [`crate::hci::HciController::send_acl_data`]'s
    /// analogous no-host-fragmentation choice on the layer below.
    pub fn send(&mut self, payload: &[u8]) -> Result<(), SerialDriverError> {
        if payload.len() > usize::from(self.peer_mtu) {
            return Err(SerialDriverError::Malformed(format!(
                "L2CAP payload {} bytes exceeds the peer's negotiated MTU of {}",
                payload.len(),
                self.peer_mtu
            )));
        }
        send_pdu(self.hci, self.acl_handle, self.remote_cid, payload)
    }

    /// Waits for the next SDU addressed to this channel, skipping
    /// unrelated ACL/signaling traffic. If the peer sends a
    /// Disconnection Request for this channel while waiting, replies to
    /// it (completing the teardown handshake on their side) and returns
    /// an error — the channel is no longer usable afterward.
    pub fn recv(&mut self) -> Result<Vec<u8>, SerialDriverError> {
        for _ in 0..MAX_SIGNALING_ROUNDS {
            let (cid, payload) = read_pdu(self.hci, self.acl_handle)?;
            if cid == self.local_cid {
                return Ok(payload);
            }
            if cid == CID_SIGNALING
                && let Some((CODE_DISCONNECTION_REQUEST, ident, data)) = parse_command(&payload)
            {
                self.reply_to_disconnect(ident, data)?;
                return Err(SerialDriverError::CommandFailed(
                    "peer closed the L2CAP channel".into(),
                ));
            }
        }
        Err(SerialDriverError::Malformed(
            "too many unrelated L2CAP PDUs while waiting for channel data".into(),
        ))
    }

    fn reply_to_disconnect(&mut self, ident: u8, data: &[u8]) -> Result<(), SerialDriverError> {
        // Disconnection Response echoes the request's DCID/SCID fields
        // verbatim (l2cap.h: `l2cap_disconn_rsp` has the same layout as
        // `l2cap_disconn_req`, and the kernel doesn't swap them).
        let echo = data.get(0..4).unwrap_or(data);
        send_command(
            self.hci,
            self.acl_handle,
            CODE_DISCONNECTION_RESPONSE,
            ident,
            echo,
        )
    }

    /// Closes the channel: sends Disconnection Request and waits for the
    /// matching Disconnection Response. Consumes `self` — the channel
    /// isn't usable afterward either way, successful teardown or not.
    pub fn disconnect(self) -> Result<(), SerialDriverError> {
        let ident: u8 = 1;
        let mut req = Vec::with_capacity(4);
        req.extend_from_slice(&self.remote_cid.to_le_bytes());
        req.extend_from_slice(&self.local_cid.to_le_bytes());
        send_command(
            self.hci,
            self.acl_handle,
            CODE_DISCONNECTION_REQUEST,
            ident,
            &req,
        )?;

        for _ in 0..MAX_SIGNALING_ROUNDS {
            let (code, cmd_ident, _data) = read_command(self.hci, self.acl_handle)?;
            if code == CODE_DISCONNECTION_RESPONSE && cmd_ident == ident {
                return Ok(());
            }
        }
        Err(SerialDriverError::Malformed(
            "too many unrelated L2CAP signaling commands waiting for Disconnection Response".into(),
        ))
    }
}

fn await_connection_response<T: Read + Write>(
    hci: &mut HciController<T>,
    acl_handle: u16,
    ident: u8,
) -> Result<u16, SerialDriverError> {
    for _ in 0..MAX_SIGNALING_ROUNDS {
        let (code, resp_ident, data) = read_command(hci, acl_handle)?;
        if resp_ident != ident {
            continue;
        }
        if code == CODE_COMMAND_REJECT {
            return Err(SerialDriverError::CommandFailed(
                "peer rejected L2CAP Connection Request".into(),
            ));
        }
        if code != CODE_CONNECTION_RESPONSE {
            continue;
        }
        let Some(dcid_bytes) = data.get(0..2) else {
            continue;
        };
        let Some(result_bytes) = data.get(4..6) else {
            continue;
        };
        let result = u16::from_le_bytes(
            result_bytes
                .try_into()
                .expect("range of width 2, checked above"),
        );
        if result == CONN_RESULT_PENDING {
            continue; // an interim status; keep waiting for the real completion
        }
        if result != CONN_RESULT_SUCCESS {
            return Err(SerialDriverError::CommandFailed(format!(
                "L2CAP connection refused, result {result:#06x}"
            )));
        }
        return Ok(u16::from_le_bytes(
            dcid_bytes
                .try_into()
                .expect("range of width 2, checked above"),
        ));
    }
    Err(SerialDriverError::Malformed(
        "too many unrelated L2CAP signaling commands waiting for Connection Response".into(),
    ))
}

fn await_connection_request<T: Read + Write>(
    hci: &mut HciController<T>,
    acl_handle: u16,
    expected_psm: u16,
) -> Result<(u16, u8), SerialDriverError> {
    for _ in 0..MAX_SIGNALING_ROUNDS {
        let (code, ident, data) = read_command(hci, acl_handle)?;
        if code != CODE_CONNECTION_REQUEST {
            continue;
        }
        let Some(psm_bytes) = data.get(0..2) else {
            continue;
        };
        let Some(scid_bytes) = data.get(2..4) else {
            continue;
        };
        let psm = u16::from_le_bytes(
            psm_bytes
                .try_into()
                .expect("range of width 2, checked above"),
        );
        if psm != expected_psm {
            continue;
        }
        return Ok((
            u16::from_le_bytes(
                scid_bytes
                    .try_into()
                    .expect("range of width 2, checked above"),
            ),
            ident,
        ));
    }
    Err(SerialDriverError::Malformed(
        "too many unrelated L2CAP signaling commands waiting for Connection Request".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serial_transport::mock::MockTransport;

    const ACL_HANDLE: u16 = 0x0042;
    const REMOTE_CID: u16 = 0x0050;
    const LOCAL_CID: u16 = CID_DYN_START;

    fn l2cap_pdu(cid: u16, payload: &[u8]) -> Vec<u8> {
        let mut pdu = (payload.len() as u16).to_le_bytes().to_vec();
        pdu.extend_from_slice(&cid.to_le_bytes());
        pdu.extend_from_slice(payload);
        pdu
    }

    fn command(code: u8, ident: u8, data: &[u8]) -> Vec<u8> {
        let mut cmd = vec![code, ident];
        cmd.extend_from_slice(&(data.len() as u16).to_le_bytes());
        cmd.extend_from_slice(data);
        cmd
    }

    fn acl_packet(handle: u16, payload: &[u8]) -> Vec<u8> {
        const PACKET_ACL_DATA: u8 = 0x02;
        const ACL_PB_START: u8 = 0x02;
        let mut pkt = vec![PACKET_ACL_DATA];
        pkt.extend_from_slice(&((handle & 0x0FFF) | (u16::from(ACL_PB_START) << 12)).to_le_bytes());
        pkt.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        pkt.extend_from_slice(payload);
        pkt
    }

    fn conn_rsp(dcid: u16, scid: u16, result: u16) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&dcid.to_le_bytes());
        data.extend_from_slice(&scid.to_le_bytes());
        data.extend_from_slice(&result.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data
    }

    fn conf_req(dcid: u16, mtu: Option<u16>) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&dcid.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        if let Some(mtu) = mtu {
            data.push(CONF_OPT_MTU);
            data.push(2);
            data.extend_from_slice(&mtu.to_le_bytes());
        }
        data
    }

    fn conf_rsp(scid: u16, result: u16) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&scid.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&result.to_le_bytes());
        data
    }

    #[test]
    fn connect_completes_connection_and_configuration_handshake() {
        let mut inbound = acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(
                    CODE_CONNECTION_RESPONSE,
                    1,
                    &conn_rsp(REMOTE_CID, LOCAL_CID, CONN_RESULT_SUCCESS),
                ),
            ),
        );
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(
                    CODE_CONFIGURATION_RESPONSE,
                    2,
                    &conf_rsp(REMOTE_CID, CONF_RESULT_SUCCESS),
                ),
            ),
        ));
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(
                    CODE_CONFIGURATION_REQUEST,
                    9,
                    &conf_req(LOCAL_CID, Some(1000)),
                ),
            ),
        ));

        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let channel = L2capChannel::connect(&mut hci, ACL_HANDLE, PSM_RFCOMM).unwrap();
        assert_eq!(channel.remote_cid, REMOTE_CID);
        assert_eq!(channel.local_cid, LOCAL_CID);
        assert_eq!(channel.peer_mtu(), 1000);
    }

    #[test]
    fn connect_reports_a_refused_connection_as_an_error() {
        let inbound = acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(CODE_CONNECTION_RESPONSE, 1, &conn_rsp(0, LOCAL_CID, 0x0002)),
            ),
        );
        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        assert!(matches!(
            L2capChannel::connect(&mut hci, ACL_HANDLE, PSM_RFCOMM),
            Err(SerialDriverError::CommandFailed(_))
        ));
    }

    #[test]
    fn connect_keeps_waiting_through_a_pending_result() {
        let mut inbound = acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(
                    CODE_CONNECTION_RESPONSE,
                    1,
                    &conn_rsp(0, LOCAL_CID, CONN_RESULT_PENDING),
                ),
            ),
        );
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(
                    CODE_CONNECTION_RESPONSE,
                    1,
                    &conn_rsp(REMOTE_CID, LOCAL_CID, CONN_RESULT_SUCCESS),
                ),
            ),
        ));
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(
                    CODE_CONFIGURATION_RESPONSE,
                    2,
                    &conf_rsp(REMOTE_CID, CONF_RESULT_SUCCESS),
                ),
            ),
        ));
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(CODE_CONFIGURATION_REQUEST, 9, &conf_req(LOCAL_CID, None)),
            ),
        ));

        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let channel = L2capChannel::connect(&mut hci, ACL_HANDLE, PSM_RFCOMM).unwrap();
        assert_eq!(channel.remote_cid, REMOTE_CID);
        assert_eq!(channel.peer_mtu(), DEFAULT_MTU);
    }

    #[test]
    fn connect_writes_the_expected_connection_request() {
        let inbound = acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(
                    CODE_CONNECTION_RESPONSE,
                    1,
                    &conn_rsp(REMOTE_CID, LOCAL_CID, CONN_RESULT_SUCCESS),
                ),
            ),
        );
        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        // The configuration phase will fail/hang past this point since
        // the mock has no more data, but the Connection Request itself
        // (this test's target) was already written before that.
        let _ = L2capChannel::connect(&mut hci, ACL_HANDLE, PSM_RFCOMM);

        let expected = acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(CODE_CONNECTION_REQUEST, 1, &{
                    let mut d = PSM_RFCOMM.to_le_bytes().to_vec();
                    d.extend_from_slice(&LOCAL_CID.to_le_bytes());
                    d
                }),
            ),
        );
        assert!(transport.outbound.starts_with(&expected));
    }

    #[test]
    fn accept_completes_connection_and_configuration_handshake() {
        let mut inbound = acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(CODE_CONNECTION_REQUEST, 5, &{
                    let mut d = PSM_RFCOMM.to_le_bytes().to_vec();
                    d.extend_from_slice(&REMOTE_CID.to_le_bytes());
                    d
                }),
            ),
        );
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(
                    CODE_CONFIGURATION_RESPONSE,
                    1,
                    &conf_rsp(REMOTE_CID, CONF_RESULT_SUCCESS),
                ),
            ),
        ));
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(
                    CODE_CONFIGURATION_REQUEST,
                    9,
                    &conf_req(LOCAL_CID, Some(500)),
                ),
            ),
        ));

        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let channel = L2capChannel::accept(&mut hci, ACL_HANDLE, PSM_RFCOMM).unwrap();
        assert_eq!(channel.remote_cid, REMOTE_CID);
        assert_eq!(channel.peer_mtu(), 500);
    }

    #[test]
    fn accept_ignores_a_connection_request_for_a_different_psm() {
        let mut inbound = acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(CODE_CONNECTION_REQUEST, 5, &{
                    let mut d = 0x0099u16.to_le_bytes().to_vec();
                    d.extend_from_slice(&REMOTE_CID.to_le_bytes());
                    d
                }),
            ),
        );
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(CODE_CONNECTION_REQUEST, 6, &{
                    let mut d = PSM_RFCOMM.to_le_bytes().to_vec();
                    d.extend_from_slice(&REMOTE_CID.to_le_bytes());
                    d
                }),
            ),
        ));
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(
                    CODE_CONFIGURATION_RESPONSE,
                    1,
                    &conf_rsp(REMOTE_CID, CONF_RESULT_SUCCESS),
                ),
            ),
        ));
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(CODE_CONFIGURATION_REQUEST, 9, &conf_req(LOCAL_CID, None)),
            ),
        ));

        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let channel = L2capChannel::accept(&mut hci, ACL_HANDLE, PSM_RFCOMM).unwrap();
        assert_eq!(channel.remote_cid, REMOTE_CID);
    }

    #[test]
    fn send_rejects_a_payload_larger_than_the_peer_mtu() {
        let mut inbound = acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(
                    CODE_CONNECTION_RESPONSE,
                    1,
                    &conn_rsp(REMOTE_CID, LOCAL_CID, CONN_RESULT_SUCCESS),
                ),
            ),
        );
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(
                    CODE_CONFIGURATION_RESPONSE,
                    2,
                    &conf_rsp(REMOTE_CID, CONF_RESULT_SUCCESS),
                ),
            ),
        ));
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(
                    CODE_CONFIGURATION_REQUEST,
                    9,
                    &conf_req(LOCAL_CID, Some(48)),
                ),
            ),
        ));

        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let mut channel = L2capChannel::connect(&mut hci, ACL_HANDLE, PSM_RFCOMM).unwrap();
        assert!(matches!(
            channel.send(&[0u8; 49]),
            Err(SerialDriverError::Malformed(_))
        ));
        channel.send(&[0u8; 48]).unwrap();
    }

    #[test]
    fn negotiate_configuration_rejects_a_peer_mtu_below_the_spec_minimum() {
        let mut inbound = acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(
                    CODE_CONNECTION_RESPONSE,
                    1,
                    &conn_rsp(REMOTE_CID, LOCAL_CID, CONN_RESULT_SUCCESS),
                ),
            ),
        );
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(
                    CODE_CONFIGURATION_REQUEST,
                    9,
                    &conf_req(LOCAL_CID, Some(10)),
                ),
            ),
        ));

        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        assert!(matches!(
            L2capChannel::connect(&mut hci, ACL_HANDLE, PSM_RFCOMM),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn recv_returns_a_payload_addressed_to_the_local_cid() {
        let mut inbound = acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(
                    CODE_CONNECTION_RESPONSE,
                    1,
                    &conn_rsp(REMOTE_CID, LOCAL_CID, CONN_RESULT_SUCCESS),
                ),
            ),
        );
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(
                    CODE_CONFIGURATION_RESPONSE,
                    2,
                    &conf_rsp(REMOTE_CID, CONF_RESULT_SUCCESS),
                ),
            ),
        ));
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(CODE_CONFIGURATION_REQUEST, 9, &conf_req(LOCAL_CID, None)),
            ),
        ));
        inbound.extend_from_slice(&acl_packet(ACL_HANDLE, &l2cap_pdu(LOCAL_CID, b"hello")));

        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let mut channel = L2capChannel::connect(&mut hci, ACL_HANDLE, PSM_RFCOMM).unwrap();
        assert_eq!(channel.recv().unwrap(), b"hello");
    }

    #[test]
    fn recv_answers_a_peer_initiated_disconnect_and_reports_it() {
        let mut inbound = acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(
                    CODE_CONNECTION_RESPONSE,
                    1,
                    &conn_rsp(REMOTE_CID, LOCAL_CID, CONN_RESULT_SUCCESS),
                ),
            ),
        );
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(
                    CODE_CONFIGURATION_RESPONSE,
                    2,
                    &conf_rsp(REMOTE_CID, CONF_RESULT_SUCCESS),
                ),
            ),
        ));
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(CODE_CONFIGURATION_REQUEST, 9, &conf_req(LOCAL_CID, None)),
            ),
        ));
        let mut disconn_req = Vec::new();
        disconn_req.extend_from_slice(&LOCAL_CID.to_le_bytes());
        disconn_req.extend_from_slice(&REMOTE_CID.to_le_bytes());
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(CODE_DISCONNECTION_REQUEST, 20, &disconn_req),
            ),
        ));

        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let mut channel = L2capChannel::connect(&mut hci, ACL_HANDLE, PSM_RFCOMM).unwrap();
        assert!(matches!(
            channel.recv(),
            Err(SerialDriverError::CommandFailed(_))
        ));
    }

    #[test]
    fn disconnect_completes_on_a_matching_response() {
        let mut inbound = acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(
                    CODE_CONNECTION_RESPONSE,
                    1,
                    &conn_rsp(REMOTE_CID, LOCAL_CID, CONN_RESULT_SUCCESS),
                ),
            ),
        );
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(
                    CODE_CONFIGURATION_RESPONSE,
                    2,
                    &conf_rsp(REMOTE_CID, CONF_RESULT_SUCCESS),
                ),
            ),
        ));
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(CODE_CONFIGURATION_REQUEST, 9, &conf_req(LOCAL_CID, None)),
            ),
        ));
        let mut disconn_rsp = Vec::new();
        disconn_rsp.extend_from_slice(&REMOTE_CID.to_le_bytes());
        disconn_rsp.extend_from_slice(&LOCAL_CID.to_le_bytes());
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(CODE_DISCONNECTION_RESPONSE, 1, &disconn_rsp),
            ),
        ));

        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let channel = L2capChannel::connect(&mut hci, ACL_HANDLE, PSM_RFCOMM).unwrap();
        channel.disconnect().unwrap();
    }

    #[test]
    fn next_ident_never_returns_zero_and_wraps_past_255() {
        let mut ident = 254u8;
        assert_eq!(next_ident(&mut ident), 255);
        assert_eq!(next_ident(&mut ident), 1);
        assert_eq!(next_ident(&mut ident), 2);
    }
}
