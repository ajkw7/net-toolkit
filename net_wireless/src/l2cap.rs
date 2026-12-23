//! L2CAP connection-oriented channel signaling (Connection/
//! Configuration/Disconnection Request-Response) over an established
//! [`crate::hci::HciController`] ACL link, multiplexing (many concurrent
//! dynamic channels per ACL link, via [`L2capMux`]), Basic mode, and
//! Enhanced Retransmission Mode (ERTM) — not the full signaling command
//! set (no Echo, Information negotiation), and, within ERTM, not the
//! Extended Control Field / Extended Window Size option (`TxWindow` is
//! capped at 63, the standard 16-bit control field's limit) or Streaming
//! Mode.
//!
//! Verified against the Linux kernel's own Bluetooth stack —
//! `include/net/bluetooth/l2cap.h` for every struct/constant referenced
//! below (`l2cap_hdr`, `l2cap_cmd_hdr`, `l2cap_conn_req`,
//! `l2cap_conn_rsp`, `l2cap_conf_req`, `l2cap_conf_rsp`,
//! `l2cap_conf_opt`, `l2cap_conf_rfc`, `l2cap_disconn_req`/`_rsp`, the
//! signaling command codes, result/reason codes, `L2CAP_PSM_RFCOMM`,
//! `L2CAP_DEFAULT_MTU`/`L2CAP_DEFAULT_MIN_MTU`, the ERTM control-field
//! masks/shifts, `L2CAP_MODE_*`, `L2CAP_FCS_*`, `L2CAP_DEFAULT_TX_WINDOW`/
//! `_MAX_TX`/`_RETRANS_TO`/`_MONITOR_TO`), `net/bluetooth/l2cap_core.c`
//! (`l2cap_add_conf_opt`, `cmd_reject_invalid_cid` confirming the
//! option-encoding and command-reject builders match the header's
//! documented layout; the FCS coverage — the whole PDU, header through
//! payload) and `lib/crc/crc16.c` (the FCS-16 table and algorithm,
//! transcribed verbatim).
//!
//! **ERTM scope, beyond Extended Control/Window and Streaming Mode
//! above:** the classic two-timer (RetransmissionTimer/MonitorTimer)
//! state machine is collapsed into one — a single retransmission
//! deadline that, on expiry, retransmits and counts toward
//! `max_transmit`, giving up once that's exceeded, rather than
//! separately tracking "still waiting for a Poll response" — and `RNR`
//! (peer busy) is parsed (so its piggybacked ack still applies) but
//! doesn't pause this crate's own sending. Both are documented
//! simplifications of the Core Spec's state diagram, not gaps in
//! frame-level correctness: retransmission still terminates (bounded by
//! `max_transmit`) either way.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::time::{Duration, Instant};

use crate::error::{CodecError, SerialDriverError};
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

/// Caps how many PDUs [`L2capMux`] buffers for one channel while a
/// caller is busy servicing a *different* channel (or a signaling
/// exchange is in progress) — so a peer flooding one channel can't grow
/// memory without bound while nobody's draining it.
const MAX_INBOX_DEPTH: usize = 16;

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

fn parse_command(payload: &[u8]) -> Option<(u8, u8, &[u8])> {
    let &code = payload.first()?;
    let &ident = payload.get(1)?;
    let len_bytes = payload.get(2..4)?;
    let len = usize::from(u16::from_le_bytes(len_bytes.try_into().ok()?));
    let data = payload.get(4..4 + len)?;
    Some((code, ident, data))
}

/// Scans a Configuration Request/Response's TLV option list
/// (`l2cap_conf_opt`: 1-byte type, 1-byte length, value) for `want_type`,
/// returning its value bytes if present.
fn find_config_option(mut options: &[u8], want_type: u8) -> Option<&[u8]> {
    for _ in 0..MAX_CONFIG_OPTIONS {
        if options.is_empty() {
            return None;
        }
        let &opt_type = options.first()?;
        let opt_len = usize::from(*options.get(1)?);
        let value = options.get(2..2 + opt_len)?;
        if (opt_type & 0x7F) == want_type {
            return Some(value);
        }
        options = options.get(2 + opt_len..)?;
    }
    None
}

fn parse_mtu_option(options: &[u8]) -> Option<u16> {
    let mtu_bytes = find_config_option(options, CONF_OPT_MTU)?.get(0..2)?;
    Some(u16::from_le_bytes(mtu_bytes.try_into().ok()?))
}

/// An established L2CAP dynamic channel: a signaling handshake
/// (Connection + Configuration) already completed, in Basic mode or —
/// if opened via [`L2capMux::connect_channel_ertm`]/
/// [`L2capMux::accept_channel_ertm`] and the peer agreed — Enhanced
/// Retransmission Mode. A plain value — it borrows nothing — so any
/// number of these can coexist over one ACL link; [`L2capMux`] (the mux
/// that created it) owns the transport, the I/O, and (for an ERTM
/// channel) the retransmission/reassembly state for
/// [`L2capMux::send`]/[`L2capMux::recv`].
#[derive(Debug)]
pub struct L2capChannel {
    local_cid: u16,
    remote_cid: u16,
    peer_mtu: u16,
    ertm: bool,
}

impl L2capChannel {
    /// The peer's declared receive MTU — the largest payload
    /// [`L2capMux::send`] will accept for this channel (Basic mode) or
    /// the largest single *segment* (ERTM mode, which transparently
    /// segments/reassembles a larger SDU across several).
    pub fn peer_mtu(&self) -> u16 {
        self.peer_mtu
    }

    /// This channel's local CID — the key [`L2capMux::recv_any`] reports
    /// data against.
    pub fn local_cid(&self) -> u16 {
        self.local_cid
    }

    /// Whether this channel negotiated Enhanced Retransmission Mode
    /// (`false` means Basic mode, including a channel that *requested*
    /// ERTM but fell back after the peer declined).
    pub fn is_ertm(&self) -> bool {
        self.ertm
    }
}

/// Owns the L2CAP signaling state and the underlying ACL link for
/// however many dynamic [`L2capChannel`]s are open on it at once —
/// `HciController::read_l2cap_pdu` (and the transport under it) has only
/// one reader, so exactly one thing may hold it; this is that thing.
/// PDUs that arrive for a channel other than the one a given
/// [`Self::recv`] call is waiting on are queued (bounded, per channel)
/// rather than dropped, so interleaved traffic for several channels
/// doesn't starve any of them.
pub struct L2capMux<'a, T> {
    hci: &'a mut HciController<T>,
    acl_handle: u16,
    next_local_cid: u16,
    active_cids: HashSet<u16>,
    inboxes: HashMap<u16, VecDeque<Vec<u8>>>,
    ertm_states: HashMap<u16, ErtmState>,
}

impl<'a, T: Read + Write> L2capMux<'a, T> {
    /// Wraps an already-connected ACL link (`acl_handle`) for L2CAP
    /// signaling and channel multiplexing.
    pub fn new(hci: &'a mut HciController<T>, acl_handle: u16) -> Self {
        Self {
            hci,
            acl_handle,
            next_local_cid: CID_DYN_START,
            active_cids: HashSet::new(),
            inboxes: HashMap::new(),
            ertm_states: HashMap::new(),
        }
    }

    fn alloc_local_cid(&mut self) -> Result<u16, SerialDriverError> {
        let cid = self.next_local_cid;
        self.next_local_cid = self.next_local_cid.checked_add(1).ok_or_else(|| {
            SerialDriverError::Malformed("exhausted the L2CAP dynamic CID space".into())
        })?;
        Ok(cid)
    }

    fn read_pdu(&mut self) -> Result<(u16, Vec<u8>), SerialDriverError> {
        let raw = self.hci.read_l2cap_pdu(self.acl_handle)?;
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

    fn send_pdu(&mut self, cid: u16, payload: &[u8]) -> Result<(), SerialDriverError> {
        let len: u16 = payload.len().try_into().map_err(|_| {
            SerialDriverError::Malformed("L2CAP payload exceeds the 16-bit Length field".into())
        })?;
        let mut pdu = Vec::with_capacity(4 + payload.len());
        pdu.extend_from_slice(&len.to_le_bytes());
        pdu.extend_from_slice(&cid.to_le_bytes());
        pdu.extend_from_slice(payload);
        self.hci.send_acl_data(self.acl_handle, &pdu)
    }

    fn send_command(&mut self, code: u8, ident: u8, data: &[u8]) -> Result<(), SerialDriverError> {
        let len: u16 = data.len().try_into().map_err(|_| {
            SerialDriverError::Malformed(
                "L2CAP signaling data exceeds the 16-bit Length field".into(),
            )
        })?;
        let mut cmd = Vec::with_capacity(4 + data.len());
        cmd.push(code);
        cmd.push(ident);
        cmd.extend_from_slice(&len.to_le_bytes());
        cmd.extend_from_slice(data);
        self.send_pdu(CID_SIGNALING, &cmd)
    }

    fn stash(&mut self, cid: u16, payload: Vec<u8>) -> Result<(), SerialDriverError> {
        if !self.active_cids.contains(&cid) && !self.ertm_states.contains_key(&cid) {
            return Ok(());
        }
        let inbox = self.inboxes.entry(cid).or_default();
        if inbox.len() >= MAX_INBOX_DEPTH {
            return Err(SerialDriverError::Malformed(format!(
                "L2CAP channel {cid:#06x}'s inbox is full ({MAX_INBOX_DEPTH} PDUs queued unread)"
            )));
        }
        inbox.push_back(payload);
        Ok(())
    }

    fn pop_inbox(&mut self, cid: u16) -> Option<Vec<u8>> {
        self.inboxes.get_mut(&cid).and_then(VecDeque::pop_front)
    }

    /// Discards any per-channel state this mux still holds for `cid` —
    /// its stashed inbox and, if it was an ERTM channel, its
    /// retransmission/reassembly state. Called whenever the mux itself
    /// determines a channel is permanently unusable (the peer closed
    /// it, or ERTM's own retry budget is exhausted), since neither
    /// case leaves the caller able to run [`Self::disconnect`]'s own
    /// cleanup — there's no live peer left to complete that handshake
    /// with. Idempotent: safe to call on a `cid` with nothing cached.
    fn forget_channel(&mut self, cid: u16) {
        self.active_cids.remove(&cid);
        self.inboxes.remove(&cid);
        self.ertm_states.remove(&cid);
    }

    /// Reads the next signaling-channel command, stashing (not
    /// discarding) any non-signaling PDU it passes over — see the
    /// struct doc.
    fn read_command(&mut self) -> Result<(u8, u8, Vec<u8>), SerialDriverError> {
        for _ in 0..MAX_SIGNALING_ROUNDS {
            let (cid, payload) = self.read_pdu()?;
            if cid != CID_SIGNALING {
                self.stash(cid, payload)?;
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

    /// Opens a channel to `psm` on this ACL link (client/initiator
    /// role): sends Connection Request, then runs the Configuration
    /// exchange in both directions.
    pub fn connect_channel(&mut self, psm: u16) -> Result<L2capChannel, SerialDriverError> {
        let local_cid = self.alloc_local_cid()?;
        let mut ident = 0u8;

        let conn_ident = next_ident(&mut ident);
        let mut req = Vec::with_capacity(4);
        req.extend_from_slice(&psm.to_le_bytes());
        req.extend_from_slice(&local_cid.to_le_bytes());
        self.send_command(CODE_CONNECTION_REQUEST, conn_ident, &req)?;

        let remote_cid = self.await_connection_response(conn_ident, local_cid)?;

        let mut channel = L2capChannel {
            local_cid,
            remote_cid,
            peer_mtu: DEFAULT_MTU,
            ertm: false,
        };
        self.negotiate_configuration(&mut channel, &mut ident)?;
        self.active_cids.insert(local_cid);
        Ok(channel)
    }

    /// Accepts an incoming channel request for `expected_psm` on this
    /// ACL link (server/acceptor role): waits for Connection Request,
    /// replies, then runs the Configuration exchange in both
    /// directions.
    pub fn accept_channel(&mut self, expected_psm: u16) -> Result<L2capChannel, SerialDriverError> {
        let local_cid = self.alloc_local_cid()?;
        let mut ident = 0u8;

        let (remote_cid, peer_ident) = self.await_connection_request(expected_psm)?;

        let mut resp = Vec::with_capacity(8);
        resp.extend_from_slice(&local_cid.to_le_bytes());
        resp.extend_from_slice(&remote_cid.to_le_bytes());
        resp.extend_from_slice(&CONN_RESULT_SUCCESS.to_le_bytes());
        resp.extend_from_slice(&0u16.to_le_bytes()); // status: no further info
        self.send_command(CODE_CONNECTION_RESPONSE, peer_ident, &resp)?;

        let mut channel = L2capChannel {
            local_cid,
            remote_cid,
            peer_mtu: DEFAULT_MTU,
            ertm: false,
        };
        self.negotiate_configuration(&mut channel, &mut ident)?;
        self.active_cids.insert(local_cid);
        Ok(channel)
    }

    /// Runs both halves of the Configuration exchange: our own request
    /// (declaring [`DEFAULT_MTU`] as what we're willing to receive) and
    /// the peer's request (learning `channel.peer_mtu`, what *they're*
    /// willing to receive and therefore the cap on [`Self::send`]). A
    /// real peer may interleave these in either order.
    fn negotiate_configuration(
        &mut self,
        channel: &mut L2capChannel,
        ident: &mut u8,
    ) -> Result<(), SerialDriverError> {
        let our_ident = self.send_configuration_request(channel, ident)?;

        let mut got_response = false;
        let mut sent_response = false;
        for _ in 0..MAX_SIGNALING_ROUNDS {
            if got_response && sent_response {
                return Ok(());
            }
            let (code, cmd_ident, data) = self.read_command()?;
            match code {
                CODE_CONFIGURATION_RESPONSE if cmd_ident == our_ident => {
                    got_response |= Self::handle_configuration_response(&data)?;
                }
                CODE_CONFIGURATION_REQUEST => {
                    sent_response |=
                        self.handle_configuration_request(channel, cmd_ident, &data)?;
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

    /// Sends our own Configuration Request (declaring [`DEFAULT_MTU`])
    /// and returns its identifier, so the caller can match the peer's
    /// response.
    fn send_configuration_request(
        &mut self,
        channel: &L2capChannel,
        ident: &mut u8,
    ) -> Result<u8, SerialDriverError> {
        let our_ident = next_ident(ident);
        let mut req = Vec::with_capacity(8);
        req.extend_from_slice(&channel.remote_cid.to_le_bytes());
        req.extend_from_slice(&0u16.to_le_bytes()); // flags: no continuation
        req.push(CONF_OPT_MTU);
        req.push(2);
        req.extend_from_slice(&DEFAULT_MTU.to_le_bytes());
        self.send_command(CODE_CONFIGURATION_REQUEST, our_ident, &req)?;
        Ok(our_ident)
    }

    /// Validates the peer's response to our Configuration Request.
    /// Returns whether it was well-formed enough to count as received.
    fn handle_configuration_response(data: &[u8]) -> Result<bool, SerialDriverError> {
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
    /// `channel.peer_mtu` and replies. Returns whether a response was
    /// sent (`false` if this request was for a different channel).
    fn handle_configuration_request(
        &mut self,
        channel: &mut L2capChannel,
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
        if dcid != channel.local_cid {
            return Ok(false); // some other channel's configuration, not this one
        }
        let mtu = parse_mtu_option(data.get(4..).unwrap_or(&[])).unwrap_or(DEFAULT_MTU);
        if mtu < MIN_MTU {
            return Err(SerialDriverError::Malformed(format!(
                "peer's L2CAP MTU {mtu} is below the spec minimum of {MIN_MTU}"
            )));
        }
        channel.peer_mtu = mtu;

        let mut resp = Vec::with_capacity(6);
        resp.extend_from_slice(&channel.remote_cid.to_le_bytes());
        resp.extend_from_slice(&0u16.to_le_bytes());
        resp.extend_from_slice(&CONF_RESULT_SUCCESS.to_le_bytes());
        self.send_command(CODE_CONFIGURATION_RESPONSE, cmd_ident, &resp)?;
        Ok(true)
    }

    /// Sends one L2CAP SDU on `channel`. Basic mode never segments a
    /// payload larger than the peer's MTU across multiple PDUs — it's
    /// simply rejected, matching
    /// [`crate::hci::HciController::send_acl_data`]'s analogous
    /// no-host-fragmentation choice on the layer below.
    pub fn send(
        &mut self,
        channel: &L2capChannel,
        payload: &[u8],
    ) -> Result<(), SerialDriverError> {
        if channel.ertm {
            return self.send_ertm(channel, payload);
        }
        if payload.len() > usize::from(channel.peer_mtu) {
            return Err(SerialDriverError::Malformed(format!(
                "L2CAP payload {} bytes exceeds the peer's negotiated MTU of {}",
                payload.len(),
                channel.peer_mtu
            )));
        }
        self.send_pdu(channel.remote_cid, payload)
    }

    /// Waits for the next SDU addressed to `channel`, first draining
    /// anything already queued in its inbox (stashed there while a
    /// previous call was servicing a *different* channel or a signaling
    /// exchange was in progress — see the struct doc), then reading raw
    /// PDUs off the wire, stashing non-matching ones instead of
    /// discarding them.
    ///
    /// A Disconnection Request naming a *different* channel is answered
    /// (as required either way) without interrupting this call; one
    /// naming `channel` itself is answered and reported as an error —
    /// the channel is no longer usable afterward.
    pub fn recv(&mut self, channel: &L2capChannel) -> Result<Vec<u8>, SerialDriverError> {
        if channel.ertm {
            return self.recv_ertm(channel);
        }
        if let Some(payload) = self.pop_inbox(channel.local_cid) {
            return Ok(payload);
        }
        for _ in 0..MAX_SIGNALING_ROUNDS {
            let (cid, payload) = self.read_pdu()?;
            if cid == channel.local_cid {
                return Ok(payload);
            }
            if cid == CID_SIGNALING {
                if let Some((CODE_DISCONNECTION_REQUEST, ident, data)) = parse_command(&payload) {
                    let closed_cid = self.handle_disconnect_request(ident, data)?;
                    if closed_cid == Some(channel.local_cid) {
                        return Err(SerialDriverError::CommandFailed(
                            "peer closed the L2CAP channel".into(),
                        ));
                    }
                }
                continue;
            }
            self.stash(cid, payload)?;
        }
        Err(SerialDriverError::Malformed(
            "too many unrelated L2CAP PDUs while waiting for channel data".into(),
        ))
    }

    /// Waits for the next SDU on *any* open channel — checking inboxes
    /// first, then reading raw PDUs — returning `(local_cid, payload)`
    /// so a caller juggling several [`L2capChannel`]s doesn't have to
    /// poll each one in a fixed order. A Disconnection Request is always
    /// answered and otherwise skipped; the caller learns a channel
    /// closed by getting [`SerialDriverError`] from a subsequent
    /// [`Self::send`]/[`Self::recv`] on it instead.
    pub fn recv_any(&mut self) -> Result<(u16, Vec<u8>), SerialDriverError> {
        if let Some((&cid, state)) = self
            .ertm_states
            .iter_mut()
            .find(|(_, s)| !s.completed_sdus.is_empty())
            && let Some(sdu) = state.completed_sdus.pop_front()
        {
            return Ok((cid, sdu));
        }
        if let Some((&cid, inbox)) = self.inboxes.iter_mut().find(|(_, q)| !q.is_empty()) {
            let payload = inbox
                .pop_front()
                .expect("just checked this inbox is non-empty");
            if let Some(remote_cid) = self.ertm_states.get(&cid).map(|s| s.remote_cid) {
                let ch = L2capChannel {
                    local_cid: cid,
                    remote_cid,
                    peer_mtu: DEFAULT_MTU,
                    ertm: true,
                };
                self.handle_ertm_pdu(&ch, &payload)?;
                if let Some(sdu) = self
                    .ertm_states
                    .get_mut(&cid)
                    .and_then(|s| s.completed_sdus.pop_front())
                {
                    return Ok((cid, sdu));
                }
            } else {
                return Ok((cid, payload));
            }
        }
        for _ in 0..MAX_SIGNALING_ROUNDS {
            let (cid, payload) = self.read_pdu()?;
            if cid == CID_SIGNALING {
                if let Some((CODE_DISCONNECTION_REQUEST, ident, data)) = parse_command(&payload) {
                    self.handle_disconnect_request(ident, data)?;
                }
                continue;
            }
            if !self.active_cids.contains(&cid) {
                continue;
            }
            if let Some(remote_cid) = self.ertm_states.get(&cid).map(|s| s.remote_cid) {
                let ch = L2capChannel {
                    local_cid: cid,
                    remote_cid,
                    peer_mtu: DEFAULT_MTU,
                    ertm: true,
                };
                self.handle_ertm_pdu(&ch, &payload)?;
                if let Some(sdu) = self
                    .ertm_states
                    .get_mut(&cid)
                    .and_then(|s| s.completed_sdus.pop_front())
                {
                    return Ok((cid, sdu));
                }
                continue;
            }
            return Ok((cid, payload));
        }
        Err(SerialDriverError::Malformed(
            "too many unrelated L2CAP PDUs while waiting for any channel's data".into(),
        ))
    }

    fn reply_to_disconnect(&mut self, ident: u8, data: &[u8]) -> Result<(), SerialDriverError> {
        // Disconnection Response echoes the request's DCID/SCID fields
        // verbatim (l2cap.h: `l2cap_disconn_rsp` has the same layout as
        // `l2cap_disconn_req`, and the kernel doesn't swap them).
        let echo = data.get(0..4).unwrap_or(data).to_vec();
        self.send_command(CODE_DISCONNECTION_RESPONSE, ident, &echo)
    }

    /// Handles a received Disconnection Request naming *any* channel —
    /// not necessarily the one the caller (`recv`/`recv_ertm`/
    /// `recv_any`) is itself waiting on. Replies (required either way)
    /// and, since the peer just told us this channel is gone and
    /// nothing will ever call [`Self::disconnect`] for it now,
    /// immediately forgets whatever this mux still cached for it —
    /// otherwise that state would sit in `inboxes`/`ertm_states`
    /// forever, freed only when the whole mux is dropped. Returns the
    /// closed CID, if the request parsed well enough to identify one,
    /// so a caller waiting specifically on that channel can still
    /// report it as an error.
    fn handle_disconnect_request(
        &mut self,
        ident: u8,
        data: &[u8],
    ) -> Result<Option<u16>, SerialDriverError> {
        let closed_cid = data
            .get(0..2)
            .and_then(|b| b.try_into().ok())
            .map(u16::from_le_bytes);
        self.reply_to_disconnect(ident, data)?;
        if let Some(cid) = closed_cid {
            self.forget_channel(cid);
        }
        Ok(closed_cid)
    }

    /// Closes `channel`: sends Disconnection Request and waits for the
    /// matching Disconnection Response. Consumes `channel` — it isn't
    /// usable afterward either way, successful teardown or not.
    pub fn disconnect(&mut self, channel: L2capChannel) -> Result<(), SerialDriverError> {
        self.forget_channel(channel.local_cid);
        let ident: u8 = 1;
        let mut req = Vec::with_capacity(4);
        req.extend_from_slice(&channel.remote_cid.to_le_bytes());
        req.extend_from_slice(&channel.local_cid.to_le_bytes());
        self.send_command(CODE_DISCONNECTION_REQUEST, ident, &req)?;

        for _ in 0..MAX_SIGNALING_ROUNDS {
            let (code, cmd_ident, _data) = self.read_command()?;
            if code == CODE_DISCONNECTION_RESPONSE && cmd_ident == ident {
                return Ok(());
            }
        }
        Err(SerialDriverError::Malformed(
            "too many unrelated L2CAP signaling commands waiting for Disconnection Response".into(),
        ))
    }

    fn await_connection_response(
        &mut self,
        ident: u8,
        local_cid: u16,
    ) -> Result<u16, SerialDriverError> {
        for _ in 0..MAX_SIGNALING_ROUNDS {
            let (code, resp_ident, data) = self.read_command()?;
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
            let Some(scid_bytes) = data.get(2..4) else {
                continue;
            };
            let Some(result_bytes) = data.get(4..6) else {
                continue;
            };
            let scid = u16::from_le_bytes(
                scid_bytes
                    .try_into()
                    .expect("range of width 2, checked above"),
            );
            if scid != local_cid {
                continue;
            }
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
            let dcid = u16::from_le_bytes(
                dcid_bytes
                    .try_into()
                    .expect("range of width 2, checked above"),
            );
            if dcid < CID_DYN_START {
                return Err(SerialDriverError::Malformed(format!(
                    "peer returned reserved L2CAP DCID {dcid:#06x}"
                )));
            }
            return Ok(dcid);
        }
        Err(SerialDriverError::Malformed(
            "too many unrelated L2CAP signaling commands waiting for Connection Response".into(),
        ))
    }

    fn await_connection_request(
        &mut self,
        expected_psm: u16,
    ) -> Result<(u16, u8), SerialDriverError> {
        for _ in 0..MAX_SIGNALING_ROUNDS {
            let (code, ident, data) = self.read_command()?;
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
            let scid = u16::from_le_bytes(
                scid_bytes
                    .try_into()
                    .expect("range of width 2, checked above"),
            );
            if scid < CID_DYN_START {
                return Err(SerialDriverError::Malformed(format!(
                    "peer requested reserved L2CAP SCID {scid:#06x}"
                )));
            }
            return Ok((scid, ident));
        }
        Err(SerialDriverError::Malformed(
            "too many unrelated L2CAP signaling commands waiting for Connection Request".into(),
        ))
    }
}

// --- Enhanced Retransmission Mode (ERTM) ---

const CONF_OPT_RFC: u8 = 0x04;
const CONF_OPT_FCS: u8 = 0x05;

const MODE_ERTM: u8 = 0x03;

const FCS_CRC16: u8 = 0x01;

/// `L2CAP_DEFAULT_TX_WINDOW` (l2cap.h) — the largest window this crate
/// ever proposes or accepts; also the hard cap enforced regardless of
/// what a peer proposes, since every TxSeq-indexed buffer in
/// [`ErtmState`] is sized to it (see [`SEQ_SPACE`]).
const DEFAULT_TX_WINDOW: u8 = 63;
/// `L2CAP_DEFAULT_MAX_TX` (l2cap.h).
const DEFAULT_MAX_TRANSMIT: u8 = 3;
/// `L2CAP_DEFAULT_RETRANS_TO` (l2cap.h), in milliseconds — the value
/// negotiated on the wire; this crate's own retransmission deadline
/// always uses it directly (see the module doc's note on the collapsed
/// timer state machine).
const DEFAULT_RETRANS_TIMEOUT_MS: u16 = 2000;
/// `L2CAP_DEFAULT_MONITOR_TO` (l2cap.h), in milliseconds — negotiated on
/// the wire for peer compatibility; this crate doesn't run a separate
/// monitor-timer state (see the module doc).
const DEFAULT_MONITOR_TIMEOUT_MS: u16 = 12000;

/// The standard (non-extended) control field's TxSeq is 6 bits — exactly
/// 64 values — so every TxSeq-indexed buffer in [`ErtmState`] is a fixed
/// array of this size, not a `Vec`/`HashMap`: its maximum size is fixed
/// by protocol structure, not caller behavior.
const SEQ_SPACE: usize = 64;
const SEQ_MASK: u8 = 0x3F;

const CTRL_FRAME_TYPE_S: u16 = 0x0001;
const CTRL_TXSEQ_SHIFT: u16 = 1;
const CTRL_TXSEQ_MASK: u16 = 0x007E;
const CTRL_SUPER_SHIFT: u16 = 2;
const CTRL_SUPER_MASK: u16 = 0x000C;
const CTRL_POLL: u16 = 0x0010;
const CTRL_FINAL: u16 = 0x0080;
const CTRL_REQSEQ_SHIFT: u16 = 8;
const CTRL_REQSEQ_MASK: u16 = 0x3F00;
const CTRL_SAR_SHIFT: u16 = 14;
const CTRL_SAR_MASK: u16 = 0xC000;

const SAR_UNSEGMENTED: u8 = 0;
const SAR_START: u8 = 1;
const SAR_END: u8 = 2;
const SAR_CONTINUE: u8 = 3;

const SUPER_RR: u8 = 0;
const SUPER_REJ: u8 = 1;
const SUPER_SREJ: u8 = 3;

const FCS_SIZE: usize = 2;
const SDU_LEN_SIZE: usize = 2;

/// Bounds `recv_ertm`'s inner read loop, the ERTM analog of
/// [`MAX_SIGNALING_ROUNDS`] — larger, since a read timeout (checked
/// against the retransmission deadline, then the loop continues) is an
/// expected, routine event here rather than something to fail fast on.
const MAX_ERTM_ROUNDS: u32 = 256;

/// Caps `ErtmState::completed_sdus` — in this crate's synchronous,
/// single-threaded design `recv_ertm` returns as soon as one SDU
/// completes, so this is only a defense-in-depth bound (mirrors
/// `sixlowpan::Reassembler`'s `MAX_PENDING_REASSEMBLIES` reasoning), not
/// something normal operation is expected to approach.
const MAX_PENDING_SDUS: usize = SEQ_SPACE;

/// CRC-16/ARC (`crc16` in `lib/crc/crc16.c`): poly `0x8005` reflected,
/// init `0`. Transcribed verbatim from the kernel's own table, the same
/// "hand-verified against a real reference" bar as `rfcomm.rs`'s FCS-8
/// table.
#[rustfmt::skip]
const CRC16_TABLE: [u16; 256] = [
    0x0000, 0xC0C1, 0xC181, 0x0140, 0xC301, 0x03C0, 0x0280, 0xC241,
    0xC601, 0x06C0, 0x0780, 0xC741, 0x0500, 0xC5C1, 0xC481, 0x0440,
    0xCC01, 0x0CC0, 0x0D80, 0xCD41, 0x0F00, 0xCFC1, 0xCE81, 0x0E40,
    0x0A00, 0xCAC1, 0xCB81, 0x0B40, 0xC901, 0x09C0, 0x0880, 0xC841,
    0xD801, 0x18C0, 0x1980, 0xD941, 0x1B00, 0xDBC1, 0xDA81, 0x1A40,
    0x1E00, 0xDEC1, 0xDF81, 0x1F40, 0xDD01, 0x1DC0, 0x1C80, 0xDC41,
    0x1400, 0xD4C1, 0xD581, 0x1540, 0xD701, 0x17C0, 0x1680, 0xD641,
    0xD201, 0x12C0, 0x1380, 0xD341, 0x1100, 0xD1C1, 0xD081, 0x1040,
    0xF001, 0x30C0, 0x3180, 0xF141, 0x3300, 0xF3C1, 0xF281, 0x3240,
    0x3600, 0xF6C1, 0xF781, 0x3740, 0xF501, 0x35C0, 0x3480, 0xF441,
    0x3C00, 0xFCC1, 0xFD81, 0x3D40, 0xFF01, 0x3FC0, 0x3E80, 0xFE41,
    0xFA01, 0x3AC0, 0x3B80, 0xFB41, 0x3900, 0xF9C1, 0xF881, 0x3840,
    0x2800, 0xE8C1, 0xE981, 0x2940, 0xEB01, 0x2BC0, 0x2A80, 0xEA41,
    0xEE01, 0x2EC0, 0x2F80, 0xEF41, 0x2D00, 0xEDC1, 0xEC81, 0x2C40,
    0xE401, 0x24C0, 0x2580, 0xE541, 0x2700, 0xE7C1, 0xE681, 0x2640,
    0x2200, 0xE2C1, 0xE381, 0x2340, 0xE101, 0x21C0, 0x2080, 0xE041,
    0xA001, 0x60C0, 0x6180, 0xA141, 0x6300, 0xA3C1, 0xA281, 0x6240,
    0x6600, 0xA6C1, 0xA781, 0x6740, 0xA501, 0x65C0, 0x6480, 0xA441,
    0x6C00, 0xACC1, 0xAD81, 0x6D40, 0xAF01, 0x6FC0, 0x6E80, 0xAE41,
    0xAA01, 0x6AC0, 0x6B80, 0xAB41, 0x6900, 0xA9C1, 0xA881, 0x6840,
    0x7800, 0xB8C1, 0xB981, 0x7940, 0xBB01, 0x7BC0, 0x7A80, 0xBA41,
    0xBE01, 0x7EC0, 0x7F80, 0xBF41, 0x7D00, 0xBDC1, 0xBC81, 0x7C40,
    0xB401, 0x74C0, 0x7580, 0xB541, 0x7700, 0xB7C1, 0xB681, 0x7640,
    0x7200, 0xB2C1, 0xB381, 0x7340, 0xB101, 0x71C0, 0x7080, 0xB041,
    0x5000, 0x90C1, 0x9181, 0x5140, 0x9301, 0x53C0, 0x5280, 0x9241,
    0x9601, 0x56C0, 0x5780, 0x9741, 0x5500, 0x95C1, 0x9481, 0x5440,
    0x9C01, 0x5CC0, 0x5D80, 0x9D41, 0x5F00, 0x9FC1, 0x9E81, 0x5E40,
    0x5A00, 0x9AC1, 0x9B81, 0x5B40, 0x9901, 0x59C0, 0x5880, 0x9841,
    0x8801, 0x48C0, 0x4980, 0x8941, 0x4B00, 0x8BC1, 0x8A81, 0x4A40,
    0x4E00, 0x8EC1, 0x8F81, 0x4F40, 0x8D01, 0x4DC0, 0x4C80, 0x8C41,
    0x4400, 0x84C1, 0x8581, 0x4540, 0x8701, 0x47C0, 0x4680, 0x8641,
    0x8201, 0x42C0, 0x4380, 0x8341, 0x4100, 0x81C1, 0x8081, 0x4040,
];

fn crc16(seed: u16, data: &[u8]) -> u16 {
    let mut crc = seed;
    for &b in data {
        let index = ((crc & 0xFF) as u8) ^ b;
        let table_entry = *CRC16_TABLE
            .get(usize::from(index))
            .expect("u8 index is always < 256");
        crc = (crc >> 8) ^ table_entry;
    }
    crc
}

fn too_short_ertm() -> SerialDriverError {
    SerialDriverError::Malformed("ERTM frame is too short".into())
}

/// One decoded ERTM frame (standard 16-bit control field only — see the
/// module doc's scope note on Extended Control).
enum ErtmFrame {
    IFrame {
        tx_seq: u8,
        req_seq: u8,
        sar: u8,
        sdu_len: Option<u16>,
        payload: Vec<u8>,
    },
    SFrame {
        req_seq: u8,
        super_type: u8,
        poll: bool,
        final_bit: bool,
    },
}

fn encode_i_frame(
    tx_seq: u8,
    req_seq: u8,
    sar: u8,
    sdu_len: Option<u16>,
    payload: &[u8],
    fcs_cid: Option<u16>,
) -> Vec<u8> {
    let control = (u16::from(tx_seq) << CTRL_TXSEQ_SHIFT)
        | (u16::from(req_seq) << CTRL_REQSEQ_SHIFT)
        | (u16::from(sar) << CTRL_SAR_SHIFT);
    let mut frame = Vec::with_capacity(2 + SDU_LEN_SIZE + payload.len() + FCS_SIZE);
    frame.extend_from_slice(&control.to_le_bytes());
    if let Some(len) = sdu_len {
        frame.extend_from_slice(&len.to_le_bytes());
    }
    frame.extend_from_slice(payload);
    append_fcs(&mut frame, fcs_cid);
    frame
}

fn encode_s_frame(
    req_seq: u8,
    super_type: u8,
    poll: bool,
    final_bit: bool,
    fcs_cid: Option<u16>,
) -> Vec<u8> {
    let control = CTRL_FRAME_TYPE_S
        | (u16::from(req_seq) << CTRL_REQSEQ_SHIFT)
        | (u16::from(super_type) << CTRL_SUPER_SHIFT)
        | if poll { CTRL_POLL } else { 0 }
        | if final_bit { CTRL_FINAL } else { 0 };
    let mut frame = control.to_le_bytes().to_vec();
    append_fcs(&mut frame, fcs_cid);
    frame
}

fn append_fcs(frame: &mut Vec<u8>, fcs_cid: Option<u16>) {
    if let Some(cid) = fcs_cid {
        let pdu_len = u16::try_from(frame.len() + FCS_SIZE).unwrap_or(u16::MAX);
        let [l0, l1] = pdu_len.to_le_bytes();
        let [c0, c1] = cid.to_le_bytes();
        let hdr = [l0, l1, c0, c1];
        let fcs = crc16(crc16(0, &hdr), frame);
        frame.extend_from_slice(&fcs.to_le_bytes());
    }
}

/// Decodes one ERTM PDU (the L2CAP basic header — Length/CID — already
/// stripped by [`L2capMux::read_pdu`]): control field, then either an
/// I-frame's optional SDU length + payload or an S-frame's fixed shape,
/// then (if `fcs_enabled`) the trailing FCS-16, verified over the
/// 4-byte L2CAP basic header `[len_le, cid_le]` plus everything before
/// the FCS (Bluetooth Core Spec Vol 3, Part A, §3.3.5).
fn decode_ertm_frame(
    data: &[u8],
    cid: u16,
    fcs_enabled: bool,
) -> Result<ErtmFrame, SerialDriverError> {
    let (body, received_fcs) = if fcs_enabled {
        let split = data
            .len()
            .checked_sub(FCS_SIZE)
            .ok_or_else(too_short_ertm)?;
        let body = data.get(..split).ok_or_else(too_short_ertm)?;
        let fcs_bytes = data.get(split..).ok_or_else(too_short_ertm)?;
        let fcs = u16::from_le_bytes(
            fcs_bytes
                .try_into()
                .expect("range of width 2, checked above"),
        );
        (body, Some(fcs))
    } else {
        (data, None)
    };
    if let Some(received) = received_fcs {
        let pdu_len = u16::try_from(data.len()).map_err(|_| too_short_ertm())?;
        let [l0, l1] = pdu_len.to_le_bytes();
        let [c0, c1] = cid.to_le_bytes();
        let hdr = [l0, l1, c0, c1];
        let computed = crc16(crc16(0, &hdr), body);
        if computed != received {
            return Err(SerialDriverError::Malformed(
                "ERTM frame check sequence (FCS) mismatch".into(),
            ));
        }
    }

    let control_bytes = body.get(0..2).ok_or_else(too_short_ertm)?;
    let control = u16::from_le_bytes(
        control_bytes
            .try_into()
            .expect("range of width 2, checked above"),
    );
    let req_seq = ((control & CTRL_REQSEQ_MASK) >> CTRL_REQSEQ_SHIFT) as u8;

    if control & CTRL_FRAME_TYPE_S != 0 {
        let super_type = ((control & CTRL_SUPER_MASK) >> CTRL_SUPER_SHIFT) as u8;
        let poll = control & CTRL_POLL != 0;
        let final_bit = control & CTRL_FINAL != 0;
        return Ok(ErtmFrame::SFrame {
            req_seq,
            super_type,
            poll,
            final_bit,
        });
    }

    let tx_seq = ((control & CTRL_TXSEQ_MASK) >> CTRL_TXSEQ_SHIFT) as u8;
    let sar = ((control & CTRL_SAR_MASK) >> CTRL_SAR_SHIFT) as u8;
    let rest = body.get(2..).ok_or_else(too_short_ertm)?;
    let (sdu_len, payload) = if sar == SAR_START {
        let len_bytes = rest.get(0..SDU_LEN_SIZE).ok_or_else(too_short_ertm)?;
        let len = u16::from_le_bytes(
            len_bytes
                .try_into()
                .expect("range of width 2, checked above"),
        );
        (
            Some(len),
            rest.get(SDU_LEN_SIZE..).ok_or_else(too_short_ertm)?,
        )
    } else {
        (None, rest)
    };
    Ok(ErtmFrame::IFrame {
        tx_seq,
        req_seq,
        sar,
        sdu_len,
        payload: payload.to_vec(),
    })
}

fn encode_rfc_option(
    mode: u8,
    tx_window: u8,
    max_transmit: u8,
    retrans_timeout_ms: u16,
    monitor_timeout_ms: u16,
    max_pdu_size: u16,
) -> Vec<u8> {
    let mut opt = Vec::with_capacity(11);
    opt.push(CONF_OPT_RFC);
    opt.push(9); // option data length: struct l2cap_conf_rfc's own size
    opt.push(mode);
    opt.push(tx_window);
    opt.push(max_transmit);
    opt.extend_from_slice(&retrans_timeout_ms.to_le_bytes());
    opt.extend_from_slice(&monitor_timeout_ms.to_le_bytes());
    opt.extend_from_slice(&max_pdu_size.to_le_bytes());
    opt
}

fn encode_fcs_option(fcs: u8) -> [u8; 3] {
    [CONF_OPT_FCS, 1, fcs]
}

fn parse_fcs_option(options: &[u8]) -> Option<u8> {
    find_config_option(options, CONF_OPT_FCS).and_then(|v| v.first().copied())
}

/// `struct l2cap_conf_rfc` (l2cap.h): `mode, txwin_size, max_transmit,
/// retrans_timeout: le16, monitor_timeout: le16, max_pdu_size: le16`.
fn parse_rfc_option(options: &[u8]) -> Option<(u8, u8, u8, u16, u16, u16)> {
    let v = find_config_option(options, CONF_OPT_RFC)?;
    let &[mode, tx_window, max_transmit, rt0, rt1, mt0, mt1, mp0, mp1] = v.get(0..9)? else {
        return None;
    };
    Some((
        mode,
        tx_window,
        max_transmit,
        u16::from_le_bytes([rt0, rt1]),
        u16::from_le_bytes([mt0, mt1]),
        u16::from_le_bytes([mp0, mp1]),
    ))
}

fn parse_config_result(data: &[u8]) -> Option<u16> {
    let result_bytes = data.get(4..6)?;
    Some(u16::from_le_bytes(result_bytes.try_into().ok()?))
}

fn too_many_config_rounds() -> SerialDriverError {
    SerialDriverError::Malformed("too many L2CAP signaling rounds negotiating configuration".into())
}

fn ertm_state_missing() -> SerialDriverError {
    SerialDriverError::Malformed(
        "no ERTM state for this channel (not opened via connect_channel_ertm/accept_channel_ertm)"
            .into(),
    )
}

type PeerErtmParams = (u8, u16, bool);

/// Negotiated ERTM parameters actually in effect for one channel — not
/// necessarily identical to what either side originally proposed (see
/// [`L2capMux::negotiate_configuration_ertm`]).
#[derive(Debug, Clone, Copy)]
struct ErtmParams {
    tx_window: u8,
    max_transmit: u8,
    max_pdu_size: u16,
    fcs_enabled: bool,
}

/// One not-yet-acknowledged outbound I-frame, kept in case it needs
/// retransmitting.
struct UnackedFrame {
    sar: u8,
    sdu_len: Option<u16>,
    payload: Vec<u8>,
    retry_count: u8,
}

/// One received-out-of-order I-frame's payload, buffered until the
/// frames ahead of it arrive.
struct BufferedFrame {
    sar: u8,
    sdu_len: Option<u16>,
    payload: Vec<u8>,
}

/// One ERTM channel's retransmission, reassembly, and reordering state —
/// see the module doc for the two documented simplifications relative to
/// the full Core Spec state machine.
struct ErtmState {
    params: ErtmParams,
    remote_cid: u16,
    retrans_timeout: Duration,

    /// TxSeq to use for the next new outbound I-frame.
    next_tx_seq: u8,
    /// The oldest TxSeq not yet acknowledged; frames in
    /// `[ack_seq, next_tx_seq)` (mod [`SEQ_SPACE`]) are outstanding.
    ack_seq: u8,
    unacked: [Option<UnackedFrame>; SEQ_SPACE],
    retransmit_deadline: Option<Instant>,
    total_retries: u32,

    /// Next TxSeq expected in order from the peer.
    expected_rx_seq: u8,
    /// Frames received out of order, buffered by their own TxSeq —
    /// `(SAR, SDU length if Start, payload)`.
    out_of_order: [Option<BufferedFrame>; SEQ_SPACE],
    /// Bit `n` set means an SREJ requesting TxSeq `n` has already been
    /// sent and doesn't need repeating for further out-of-order arrivals
    /// — [`SEQ_SPACE`] is exactly 64, so a `u64` bitmask (not a
    /// `BTreeSet`) covers the whole space.
    srej_sent: u64,
    /// In-progress SDU reassembly: `(declared total length, bytes so far)`.
    rx_sdu: Option<(u16, Vec<u8>)>,
    completed_sdus: VecDeque<Vec<u8>>,

    /// `Instant::now` in production; a test hook overrides this to make
    /// retransmission-timer expiry deterministic without real sleeping.
    clock: fn() -> Instant,
}

impl ErtmState {
    fn new(params: ErtmParams) -> Self {
        Self {
            params,
            remote_cid: 0,
            retrans_timeout: Duration::from_millis(u64::from(DEFAULT_RETRANS_TIMEOUT_MS)),
            next_tx_seq: 0,
            ack_seq: 0,
            unacked: std::array::from_fn(|_| None),
            retransmit_deadline: None,
            total_retries: 0,
            expected_rx_seq: 0,
            out_of_order: std::array::from_fn(|_| None),
            srej_sent: 0,
            rx_sdu: None,
            completed_sdus: VecDeque::new(),
            clock: Instant::now,
        }
    }
}

/// Applies one received segment to reassembly: delivers it directly
/// (`Unsegmented`), starts a new SDU (`Start`), or extends/completes the
/// in-progress one (`Continue`/`End`) — bounded by the `Start` frame's
/// own declared SDU length either way, not by caller behavior.
fn deliver_segment(
    state: &mut ErtmState,
    sar: u8,
    sdu_len: Option<u16>,
    payload: Vec<u8>,
) -> Result<(), SerialDriverError> {
    match sar {
        SAR_UNSEGMENTED => {
            if state.rx_sdu.is_some() {
                return Err(SerialDriverError::Malformed(
                    "ERTM unsegmented frame received while segmented SDU is in progress".into(),
                ));
            }
            push_completed(state, payload)?;
        }
        SAR_START => {
            if state.rx_sdu.is_some() {
                return Err(SerialDriverError::Malformed(
                    "ERTM Start segment received while another SDU is in progress".into(),
                ));
            }
            let len = sdu_len.ok_or_else(|| {
                SerialDriverError::Malformed("ERTM Start segment missing its SDU length".into())
            })?;
            if payload.len() > usize::from(len) {
                return Err(SerialDriverError::Malformed(
                    "ERTM Start segment exceeds its own declared SDU length".into(),
                ));
            }
            state.rx_sdu = Some((len, payload));
        }
        SAR_CONTINUE | SAR_END => {
            let Some((len, buf)) = state.rx_sdu.as_mut() else {
                return Err(SerialDriverError::Malformed(
                    "ERTM Continue/End segment without a preceding Start".into(),
                ));
            };
            if buf.len() + payload.len() > usize::from(*len) {
                return Err(SerialDriverError::Malformed(
                    "ERTM SDU exceeds its own declared length".into(),
                ));
            }
            buf.extend_from_slice(&payload);
            if sar == SAR_END {
                let (expected_len, completed) = state.rx_sdu.take().expect("checked Some above");
                if completed.len() != usize::from(expected_len) {
                    return Err(SerialDriverError::Malformed(format!(
                        "ERTM SDU length mismatch: expected {expected_len} bytes, got {}",
                        completed.len()
                    )));
                }
                push_completed(state, completed)?;
            }
        }
        _ => {
            return Err(SerialDriverError::Malformed(
                "invalid ERTM SAR value".into(),
            ));
        }
    }
    Ok(())
}

fn push_completed(state: &mut ErtmState, sdu: Vec<u8>) -> Result<(), SerialDriverError> {
    if state.completed_sdus.len() >= MAX_PENDING_SDUS {
        return Err(SerialDriverError::Malformed(
            "too many completed ERTM SDUs queued without being read".into(),
        ));
    }
    state.completed_sdus.push_back(sdu);
    Ok(())
}

impl<'a, T: Read + Write> L2capMux<'a, T> {
    /// Opens a channel to `psm`, requesting Enhanced Retransmission Mode
    /// — falling back to plain Basic mode (the same handshake
    /// [`Self::connect_channel`] runs) if the peer's Configuration
    /// Response declines it (`L2CAP_CONF_UNACCEPT`), the graceful
    /// degradation a real stack performs.
    pub fn connect_channel_ertm(&mut self, psm: u16) -> Result<L2capChannel, SerialDriverError> {
        let local_cid = self.alloc_local_cid()?;
        let mut ident = 0u8;

        let conn_ident = next_ident(&mut ident);
        let mut req = Vec::with_capacity(4);
        req.extend_from_slice(&psm.to_le_bytes());
        req.extend_from_slice(&local_cid.to_le_bytes());
        self.send_command(CODE_CONNECTION_REQUEST, conn_ident, &req)?;

        let remote_cid = self.await_connection_response(conn_ident, local_cid)?;

        let mut channel = L2capChannel {
            local_cid,
            remote_cid,
            peer_mtu: DEFAULT_MTU,
            ertm: false,
        };
        self.negotiate_configuration_ertm(&mut channel, &mut ident)?;
        Ok(channel)
    }

    /// Accepts an incoming channel request for `expected_psm`, agreeing
    /// to Enhanced Retransmission Mode if the peer's own Configuration
    /// Request proposes it, otherwise falling back to plain Basic mode
    /// (the same handshake [`Self::accept_channel`] runs).
    pub fn accept_channel_ertm(
        &mut self,
        expected_psm: u16,
    ) -> Result<L2capChannel, SerialDriverError> {
        let local_cid = self.alloc_local_cid()?;
        let mut ident = 0u8;

        let (remote_cid, peer_ident) = self.await_connection_request(expected_psm)?;

        let mut resp = Vec::with_capacity(8);
        resp.extend_from_slice(&local_cid.to_le_bytes());
        resp.extend_from_slice(&remote_cid.to_le_bytes());
        resp.extend_from_slice(&CONN_RESULT_SUCCESS.to_le_bytes());
        resp.extend_from_slice(&0u16.to_le_bytes());
        self.send_command(CODE_CONNECTION_RESPONSE, peer_ident, &resp)?;

        let mut channel = L2capChannel {
            local_cid,
            remote_cid,
            peer_mtu: DEFAULT_MTU,
            ertm: false,
        };
        self.negotiate_configuration_ertm(&mut channel, &mut ident)?;
        Ok(channel)
    }

    fn send_ertm_configuration_request(
        &mut self,
        channel: &L2capChannel,
        ident: &mut u8,
    ) -> Result<u8, SerialDriverError> {
        let our_ident = next_ident(ident);
        let mut req = Vec::with_capacity(28);
        req.extend_from_slice(&channel.remote_cid.to_le_bytes());
        req.extend_from_slice(&0u16.to_le_bytes());
        req.push(CONF_OPT_MTU);
        req.push(2);
        req.extend_from_slice(&DEFAULT_MTU.to_le_bytes());
        req.extend_from_slice(&encode_rfc_option(
            MODE_ERTM,
            DEFAULT_TX_WINDOW,
            DEFAULT_MAX_TRANSMIT,
            DEFAULT_RETRANS_TIMEOUT_MS,
            DEFAULT_MONITOR_TIMEOUT_MS,
            DEFAULT_MTU,
        ));
        req.extend_from_slice(&encode_fcs_option(FCS_CRC16));
        self.send_command(CODE_CONFIGURATION_REQUEST, our_ident, &req)?;
        Ok(our_ident)
    }

    /// Handles the peer's own Configuration Request during ERTM
    /// negotiation: plain MTU handling (as [`Self::handle_configuration_request`])
    /// if it doesn't propose ERTM, or accepts an ERTM proposal and
    /// returns its `(tx_window, max_pdu_size)`. Returns `(handled,
    /// ertm_params)` — `handled` false means this request named a
    /// different channel, same meaning as the Basic-mode equivalent.
    fn handle_ertm_configuration_request(
        &mut self,
        channel: &mut L2capChannel,
        cmd_ident: u8,
        data: &[u8],
    ) -> Result<(bool, Option<PeerErtmParams>), SerialDriverError> {
        let Some(dcid_bytes) = data.get(0..2) else {
            return Ok((false, None));
        };
        let dcid = u16::from_le_bytes(
            dcid_bytes
                .try_into()
                .expect("range of width 2, checked above"),
        );
        if dcid != channel.local_cid {
            return Ok((false, None));
        }
        let options = data.get(4..).unwrap_or(&[]);
        if let Some(mtu) = parse_mtu_option(options) {
            if mtu < MIN_MTU {
                return Err(SerialDriverError::Malformed(format!(
                    "peer's L2CAP MTU {mtu} is below the spec minimum of {MIN_MTU}"
                )));
            }
            channel.peer_mtu = mtu;
        }
        let ertm_request =
            if let Some((mode, tx_window, _max_transmit, _retrans_to, _monitor_to, max_pdu)) =
                parse_rfc_option(options)
                && mode == MODE_ERTM
            {
                if max_pdu < MIN_MTU {
                    return Err(SerialDriverError::Malformed(format!(
                        "peer's ERTM max_pdu_size {max_pdu} is below the spec minimum of {MIN_MTU}"
                    )));
                }
                // Core Spec Vol 3 Part A §5.5: FCS is disabled only if both sides
                // agree on FCS=0; otherwise CRC-16 FCS stays enabled.
                let fcs_enabled = parse_fcs_option(options) != Some(0);
                Some((tx_window, max_pdu, fcs_enabled))
            } else {
                None
            };

        let mut resp = Vec::with_capacity(20);
        resp.extend_from_slice(&channel.remote_cid.to_le_bytes());
        resp.extend_from_slice(&0u16.to_le_bytes());
        resp.extend_from_slice(&CONF_RESULT_SUCCESS.to_le_bytes());
        if let Some((_, _, fcs_enabled)) = ertm_request {
            resp.extend_from_slice(&encode_rfc_option(
                MODE_ERTM,
                DEFAULT_TX_WINDOW,
                DEFAULT_MAX_TRANSMIT,
                DEFAULT_RETRANS_TIMEOUT_MS,
                DEFAULT_MONITOR_TIMEOUT_MS,
                DEFAULT_MTU,
            ));
            resp.extend_from_slice(&encode_fcs_option(if fcs_enabled { FCS_CRC16 } else { 0 }));
        }
        self.send_command(CODE_CONFIGURATION_RESPONSE, cmd_ident, &resp)?;
        Ok((true, ertm_request))
    }

    /// Runs the Configuration exchange requesting ERTM, in both
    /// directions at once — the same dual-wait shape as
    /// [`Self::negotiate_configuration`] (a real peer may send its own
    /// request before or after responding to ours). If the peer declines
    /// our own ERTM proposal, falls back to a fresh plain
    /// [`Self::negotiate_configuration`] round (Basic mode) rather than
    /// trying to interpret a counter-proposal.
    fn negotiate_configuration_ertm(
        &mut self,
        channel: &mut L2capChannel,
        ident: &mut u8,
    ) -> Result<(), SerialDriverError> {
        let our_ident = self.send_ertm_configuration_request(channel, ident)?;

        let mut our_outcome: Option<bool> = None;
        let mut sent_response = false;
        let mut peer_ertm_params: Option<PeerErtmParams> = None;

        for _ in 0..MAX_SIGNALING_ROUNDS {
            if our_outcome.is_some() && sent_response {
                break;
            }
            let (code, cmd_ident, data) = self.read_command()?;
            match code {
                CODE_CONFIGURATION_RESPONSE if cmd_ident == our_ident => {
                    let result = parse_config_result(&data);
                    our_outcome = Some(result == Some(CONF_RESULT_SUCCESS));
                }
                CODE_CONFIGURATION_REQUEST => {
                    let (handled, ertm_params) =
                        self.handle_ertm_configuration_request(channel, cmd_ident, &data)?;
                    if handled {
                        sent_response = true;
                        peer_ertm_params = ertm_params;
                    }
                }
                CODE_COMMAND_REJECT if cmd_ident == our_ident => {
                    return Err(SerialDriverError::CommandFailed(
                        "peer rejected L2CAP Configuration Request".into(),
                    ));
                }
                _ => continue,
            }
        }

        let our_ertm_ok = our_outcome.ok_or_else(too_many_config_rounds)?;
        if !sent_response {
            return Err(too_many_config_rounds());
        }
        if !our_ertm_ok || peer_ertm_params.is_none() {
            self.fallback_to_basic_configuration(channel, ident)?;
            self.active_cids.insert(channel.local_cid);
            return Ok(());
        }

        let (peer_tx_window, peer_max_pdu, peer_fcs_enabled) =
            peer_ertm_params.unwrap_or((DEFAULT_TX_WINDOW, DEFAULT_MTU, true));
        let params = ErtmParams {
            tx_window: peer_tx_window.clamp(1, DEFAULT_TX_WINDOW),
            max_transmit: DEFAULT_MAX_TRANSMIT,
            max_pdu_size: peer_max_pdu.min(DEFAULT_MTU),
            fcs_enabled: peer_fcs_enabled,
        };
        let mut ertm_state = ErtmState::new(params);
        ertm_state.remote_cid = channel.remote_cid;
        channel.ertm = true;
        self.active_cids.insert(channel.local_cid);
        self.ertm_states.insert(channel.local_cid, ertm_state);
        Ok(())
    }

    /// Completes negotiation in Basic mode after the peer declined our
    /// ERTM proposal: sends a fresh plain-MTU Configuration Request and
    /// waits only for *its* response — the peer's own request was
    /// already answered during the ERTM attempt (see
    /// [`Self::negotiate_configuration_ertm`]), so this doesn't wait on
    /// a second one, though it still answers one gracefully if the peer
    /// happens to send it anyway.
    fn fallback_to_basic_configuration(
        &mut self,
        channel: &mut L2capChannel,
        ident: &mut u8,
    ) -> Result<(), SerialDriverError> {
        let our_ident = self.send_configuration_request(channel, ident)?;
        for _ in 0..MAX_SIGNALING_ROUNDS {
            let (code, cmd_ident, data) = self.read_command()?;
            match code {
                CODE_CONFIGURATION_RESPONSE if cmd_ident == our_ident => {
                    Self::handle_configuration_response(&data)?;
                    return Ok(());
                }
                CODE_CONFIGURATION_REQUEST => {
                    let _ = self.handle_configuration_request(channel, cmd_ident, &data)?;
                }
                CODE_COMMAND_REJECT if cmd_ident == our_ident => {
                    return Err(SerialDriverError::CommandFailed(
                        "peer rejected L2CAP Configuration Request".into(),
                    ));
                }
                _ => continue,
            }
        }
        Err(too_many_config_rounds())
    }

    fn read_pdu_or_timeout(&mut self) -> Result<Option<(u16, Vec<u8>)>, SerialDriverError> {
        match self.read_pdu() {
            Ok(v) => Ok(Some(v)),
            Err(SerialDriverError::Timeout) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn send_s_frame(
        &mut self,
        channel: &L2capChannel,
        super_type: u8,
        poll: bool,
        final_bit: bool,
        req_seq: u8,
    ) -> Result<(), SerialDriverError> {
        let fcs_enabled = self
            .ertm_states
            .get(&channel.local_cid)
            .ok_or_else(ertm_state_missing)?
            .params
            .fcs_enabled;
        let frame = encode_s_frame(
            req_seq,
            super_type,
            poll,
            final_bit,
            fcs_enabled.then_some(channel.remote_cid),
        );
        self.send_pdu(channel.remote_cid, &frame)
    }

    /// Applies a piggybacked or standalone acknowledgement: advances
    /// `ack_seq` to `req_seq`, freeing every frame that covers, and
    /// resets the retransmission deadline (cleared entirely if nothing
    /// remains outstanding). An implausible `req_seq` (further ahead
    /// than we've actually sent) is ignored rather than corrupting the
    /// window — a malformed/adversarial peer shouldn't be able to make
    /// this crate think frames it never sent are outstanding.
    fn process_ack(
        &mut self,
        channel: &L2capChannel,
        req_seq: u8,
    ) -> Result<(), SerialDriverError> {
        let state = self
            .ertm_states
            .get_mut(&channel.local_cid)
            .ok_or_else(ertm_state_missing)?;
        let advance = req_seq.wrapping_sub(state.ack_seq) & SEQ_MASK;
        let outstanding = state.next_tx_seq.wrapping_sub(state.ack_seq) & SEQ_MASK;
        if advance == 0 || advance > outstanding {
            return Ok(());
        }
        let mut seq = state.ack_seq;
        for _ in 0..advance {
            if let Some(slot) = state.unacked.get_mut(usize::from(seq)) {
                *slot = None;
            }
            seq = seq.wrapping_add(1) & SEQ_MASK;
        }
        state.ack_seq = req_seq;
        if state.ack_seq == state.next_tx_seq {
            state.retransmit_deadline = None;
            state.total_retries = 0;
        } else {
            state.retransmit_deadline = Some((state.clock)() + state.retrans_timeout);
        }
        Ok(())
    }

    /// Go-Back-N retransmission (a received `REJ`, or the retransmission
    /// timer firing): resends every still-outstanding frame from
    /// `from_seq` onward, each counting toward its own [`UnackedFrame::retry_count`]
    /// against [`ErtmParams::max_transmit`].
    fn retransmit_from(
        &mut self,
        channel: &L2capChannel,
        from_seq: u8,
    ) -> Result<(), SerialDriverError> {
        let (frames, fcs_enabled, req_seq) = {
            let state = self
                .ertm_states
                .get_mut(&channel.local_cid)
                .ok_or_else(ertm_state_missing)?;
            let mut seq = from_seq;
            let mut frames = Vec::new();
            for _ in 0..SEQ_SPACE {
                if seq == state.next_tx_seq {
                    break;
                }
                if let Some(unacked) = state
                    .unacked
                    .get_mut(usize::from(seq))
                    .and_then(Option::as_mut)
                {
                    unacked.retry_count += 1;
                    if unacked.retry_count > state.params.max_transmit {
                        self.forget_channel(channel.local_cid);
                        return Err(SerialDriverError::CommandFailed(
                            "ERTM peer stopped acknowledging; exceeded max_transmit retries".into(),
                        ));
                    }
                    frames.push((seq, unacked.sar, unacked.sdu_len, unacked.payload.clone()));
                }
                seq = seq.wrapping_add(1) & SEQ_MASK;
            }
            state.retransmit_deadline = Some((state.clock)() + state.retrans_timeout);
            (frames, state.params.fcs_enabled, state.expected_rx_seq)
        };
        for (tx_seq, sar, sdu_len, payload) in frames {
            let frame = encode_i_frame(
                tx_seq,
                req_seq,
                sar,
                sdu_len,
                &payload,
                fcs_enabled.then_some(channel.remote_cid),
            );
            self.send_pdu(channel.remote_cid, &frame)?;
        }
        Ok(())
    }

    /// Selective retransmission (a received `SREJ` naming exactly one
    /// TxSeq) — unlike [`Self::retransmit_from`], doesn't touch any
    /// frame but the one requested.
    fn retransmit_one(&mut self, channel: &L2capChannel, seq: u8) -> Result<(), SerialDriverError> {
        let frame = {
            let state = self
                .ertm_states
                .get_mut(&channel.local_cid)
                .ok_or_else(ertm_state_missing)?;
            let req_seq = state.expected_rx_seq;
            let fcs_enabled = state.params.fcs_enabled;
            let max_transmit = state.params.max_transmit;
            let Some(unacked) = state
                .unacked
                .get_mut(usize::from(seq))
                .and_then(Option::as_mut)
            else {
                return Ok(());
            };
            unacked.retry_count += 1;
            if unacked.retry_count > max_transmit {
                self.forget_channel(channel.local_cid);
                return Err(SerialDriverError::CommandFailed(
                    "ERTM peer stopped acknowledging; exceeded max_transmit retries".into(),
                ));
            }
            let frame = encode_i_frame(
                seq,
                req_seq,
                unacked.sar,
                unacked.sdu_len,
                &unacked.payload,
                fcs_enabled.then_some(channel.remote_cid),
            );
            state.retransmit_deadline = Some((state.clock)() + state.retrans_timeout);
            frame
        };
        self.send_pdu(channel.remote_cid, &frame)
    }

    /// Applies one received I-frame: in order, delivers it and drains any
    /// now-contiguous buffered frames behind it, then sends `RR` — unless
    /// that drain itself stops at a *new* gap for which a later sequence
    /// is already buffered (proof it's a real loss, not just a frame not
    /// yet sent), in which case it sends `SREJ` for that gap instead; out
    /// of order but within the negotiated window, buffers the frame and
    /// sends `SREJ` for the still-missing sequence; outside the window,
    /// ignores it as stale. Never sends more than one `SREJ` per
    /// outstanding gap (tracked via `srej_sent`).
    fn process_i_frame(
        &mut self,
        channel: &L2capChannel,
        tx_seq: u8,
        sar: u8,
        sdu_len: Option<u16>,
        payload: Vec<u8>,
    ) -> Result<(), SerialDriverError> {
        enum Outcome {
            Delivered { ack_seq: u8 },
            Buffered { srej_seq: u8 },
            Duplicate { ack_seq: u8 },
            Ignored,
        }

        let outcome = {
            let state = self
                .ertm_states
                .get_mut(&channel.local_cid)
                .ok_or_else(ertm_state_missing)?;

            let gap = tx_seq.wrapping_sub(state.expected_rx_seq) & SEQ_MASK;
            if gap != 0 && gap >= state.params.tx_window {
                // Core Spec Vol 3 Part A §8.6.5.9: acknowledge duplicates with RR.
                Outcome::Duplicate {
                    ack_seq: state.expected_rx_seq,
                }
            } else if gap == 0 {
                deliver_segment(state, sar, sdu_len, payload)?;
                state.srej_sent &= !(1u64 << state.expected_rx_seq);
                state.expected_rx_seq = state.expected_rx_seq.wrapping_add(1) & SEQ_MASK;
                for _ in 0..SEQ_SPACE {
                    if state.completed_sdus.len() >= MAX_PENDING_SDUS {
                        break;
                    }
                    let idx = usize::from(state.expected_rx_seq);
                    let Some(buffered) = state.out_of_order.get_mut(idx).and_then(Option::take)
                    else {
                        break;
                    };
                    deliver_segment(state, buffered.sar, buffered.sdu_len, buffered.payload)?;
                    state.srej_sent &= !(1u64 << state.expected_rx_seq);
                    state.expected_rx_seq = state.expected_rx_seq.wrapping_add(1) & SEQ_MASK;
                }
                let missing = state.expected_rx_seq;
                let bit = 1u64 << missing;
                let gap_confirmed = state.out_of_order.iter().any(Option::is_some);
                if gap_confirmed && state.srej_sent & bit == 0 {
                    state.srej_sent |= bit;
                    Outcome::Buffered { srej_seq: missing }
                } else {
                    Outcome::Delivered { ack_seq: missing }
                }
            } else {
                let idx = usize::from(tx_seq);
                if let Some(slot) = state.out_of_order.get_mut(idx)
                    && slot.is_none()
                {
                    *slot = Some(BufferedFrame {
                        sar,
                        sdu_len,
                        payload,
                    });
                }
                let missing = state.expected_rx_seq;
                let bit = 1u64 << missing;
                if state.srej_sent & bit == 0 {
                    state.srej_sent |= bit;
                    Outcome::Buffered { srej_seq: missing }
                } else {
                    Outcome::Ignored
                }
            }
        };

        match outcome {
            Outcome::Delivered { ack_seq } | Outcome::Duplicate { ack_seq } => {
                self.send_s_frame(channel, SUPER_RR, false, false, ack_seq)
            }
            Outcome::Buffered { srej_seq } => {
                self.send_s_frame(channel, SUPER_SREJ, false, false, srej_seq)
            }
            Outcome::Ignored => Ok(()),
        }
    }

    fn is_valid_req_seq(&self, local_cid: u16, req_seq: u8) -> Result<bool, SerialDriverError> {
        let state = self
            .ertm_states
            .get(&local_cid)
            .ok_or_else(ertm_state_missing)?;
        let offset = req_seq.wrapping_sub(state.ack_seq) & SEQ_MASK;
        let outstanding = state.next_tx_seq.wrapping_sub(state.ack_seq) & SEQ_MASK;
        Ok(offset < outstanding)
    }

    fn handle_ertm_pdu(
        &mut self,
        channel: &L2capChannel,
        raw: &[u8],
    ) -> Result<(), SerialDriverError> {
        let fcs_enabled = self
            .ertm_states
            .get(&channel.local_cid)
            .ok_or_else(ertm_state_missing)?
            .params
            .fcs_enabled;
        let frame = decode_ertm_frame(raw, channel.local_cid, fcs_enabled)?;
        match frame {
            ErtmFrame::IFrame {
                tx_seq,
                req_seq,
                sar,
                sdu_len,
                payload,
            } => {
                self.process_ack(channel, req_seq)?;
                self.process_i_frame(channel, tx_seq, sar, sdu_len, payload)?;
            }
            ErtmFrame::SFrame {
                req_seq,
                super_type,
                poll,
                final_bit,
            } => {
                if super_type != SUPER_SREJ || final_bit {
                    self.process_ack(channel, req_seq)?;
                }
                match super_type {
                    SUPER_REJ if self.is_valid_req_seq(channel.local_cid, req_seq)? => {
                        self.retransmit_from(channel, req_seq)?;
                    }
                    SUPER_SREJ if self.is_valid_req_seq(channel.local_cid, req_seq)? => {
                        self.retransmit_one(channel, req_seq)?;
                    }
                    _ => {}
                }
                if poll {
                    // A definitive, authoritative status reply to the
                    // peer's Poll — Core Spec's Poll/Final procedure
                    // expects `F=1` here specifically (not just any ack)
                    // so the peer can reset its own retry state.
                    let ack_seq = self
                        .ertm_states
                        .get(&channel.local_cid)
                        .ok_or_else(ertm_state_missing)?
                        .expected_rx_seq;
                    self.send_s_frame(channel, SUPER_RR, false, true, ack_seq)?;
                }
            }
        }
        Ok(())
    }

    /// Checks whether the retransmission deadline has passed and, if so,
    /// retransmits every outstanding frame (Go-Back-N) — the module
    /// doc's collapsed single-timer model. Exceeding `max_transmit`
    /// total timer-driven retries is a hard failure: the peer has
    /// stopped responding.
    fn check_ertm_retransmit_timer(
        &mut self,
        channel: &L2capChannel,
    ) -> Result<(), SerialDriverError> {
        let from_seq = {
            let state = self
                .ertm_states
                .get_mut(&channel.local_cid)
                .ok_or_else(ertm_state_missing)?;
            let Some(deadline) = state.retransmit_deadline else {
                return Ok(());
            };
            if (state.clock)() < deadline {
                return Ok(());
            }
            state.total_retries += 1;
            if state.total_retries > u32::from(state.params.max_transmit) {
                self.forget_channel(channel.local_cid);
                return Err(SerialDriverError::CommandFailed(
                    "ERTM retransmission timer expired too many times without a response".into(),
                ));
            }
            state.ack_seq
        };
        self.retransmit_from(channel, from_seq)
    }

    /// Sends one SDU on an ERTM `channel`, transparently segmenting it
    /// (`Start`/`Continue`/`End`) if it exceeds the peer's negotiated
    /// max PDU size. Fails immediately if the transmit window doesn't
    /// have room for every segment — this crate's synchronous design
    /// doesn't block waiting for acks; a caller that hits this should
    /// call [`Self::recv`] (which processes incoming acks even while
    /// waiting for data) and retry.
    fn send_ertm(
        &mut self,
        channel: &L2capChannel,
        payload: &[u8],
    ) -> Result<(), SerialDriverError> {
        let (max_pdu, tx_window, outstanding) = {
            let state = self
                .ertm_states
                .get(&channel.local_cid)
                .ok_or_else(ertm_state_missing)?;
            (
                usize::from(state.params.max_pdu_size),
                state.params.tx_window,
                state.next_tx_seq.wrapping_sub(state.ack_seq) & SEQ_MASK,
            )
        };
        if max_pdu == 0 {
            return Err(SerialDriverError::Malformed(
                "ERTM peer declared a zero max PDU size".into(),
            ));
        }
        let sdu_len: u16 = payload.len().try_into().map_err(|_| {
            SerialDriverError::Malformed("ERTM SDU exceeds the 16-bit SDU length field".into())
        })?;

        let mut segments: Vec<(u8, Option<u16>, &[u8])> = Vec::new();
        if payload.len() <= max_pdu {
            segments.push((SAR_UNSEGMENTED, None, payload));
        } else {
            let first_len = max_pdu
                .saturating_sub(SDU_LEN_SIZE)
                .max(1)
                .min(payload.len());
            let (first, mut rest) = payload.split_at(first_len);
            segments.push((SAR_START, Some(sdu_len), first));
            while rest.len() > max_pdu {
                let (chunk, remainder) = rest.split_at(max_pdu);
                segments.push((SAR_CONTINUE, None, chunk));
                rest = remainder;
            }
            segments.push((SAR_END, None, rest));
        }

        if usize::from(outstanding) + segments.len() > usize::from(tx_window) {
            return Err(SerialDriverError::CommandFailed(
                "no ERTM transmit window available — call recv() to process pending acks first"
                    .into(),
            ));
        }

        for (sar, seg_sdu_len, chunk) in segments {
            self.send_i_frame(channel, sar, seg_sdu_len, chunk)?;
        }
        Ok(())
    }

    fn send_i_frame(
        &mut self,
        channel: &L2capChannel,
        sar: u8,
        sdu_len: Option<u16>,
        payload: &[u8],
    ) -> Result<(), SerialDriverError> {
        let frame = {
            let state = self
                .ertm_states
                .get_mut(&channel.local_cid)
                .ok_or_else(ertm_state_missing)?;
            let tx_seq = state.next_tx_seq;
            let req_seq = state.expected_rx_seq;
            let frame = encode_i_frame(
                tx_seq,
                req_seq,
                sar,
                sdu_len,
                payload,
                state.params.fcs_enabled.then_some(channel.remote_cid),
            );

            let slot = state
                .unacked
                .get_mut(usize::from(tx_seq))
                .expect("tx_seq < SEQ_SPACE by construction");
            *slot = Some(UnackedFrame {
                sar,
                sdu_len,
                payload: payload.to_vec(),
                retry_count: 0,
            });
            state.next_tx_seq = tx_seq.wrapping_add(1) & SEQ_MASK;
            if state.retransmit_deadline.is_none() {
                state.retransmit_deadline = Some((state.clock)() + state.retrans_timeout);
            }
            frame
        };
        self.send_pdu(channel.remote_cid, &frame)
    }

    /// Waits for the next complete SDU on an ERTM `channel`: drains
    /// [`ErtmState::completed_sdus`] first, then reads raw PDUs,
    /// treating a read timeout as "check the retransmission timer, keep
    /// waiting" rather than a hard failure (this crate's
    /// blocking-read-with-timeout transport model stands in for a real
    /// background clock — see the module doc).
    fn recv_ertm(&mut self, channel: &L2capChannel) -> Result<Vec<u8>, SerialDriverError> {
        if let Some(state) = self.ertm_states.get_mut(&channel.local_cid)
            && let Some(sdu) = state.completed_sdus.pop_front()
        {
            return Ok(sdu);
        }
        while let Some(payload) = self.pop_inbox(channel.local_cid) {
            self.handle_ertm_pdu(channel, &payload)?;
            if let Some(state) = self.ertm_states.get_mut(&channel.local_cid)
                && let Some(sdu) = state.completed_sdus.pop_front()
            {
                return Ok(sdu);
            }
        }

        for _ in 0..MAX_ERTM_ROUNDS {
            match self.read_pdu_or_timeout()? {
                Some((cid, payload)) if cid == channel.local_cid => {
                    self.handle_ertm_pdu(channel, &payload)?;
                    if let Some(state) = self.ertm_states.get_mut(&channel.local_cid)
                        && let Some(sdu) = state.completed_sdus.pop_front()
                    {
                        return Ok(sdu);
                    }
                }
                Some((cid, payload)) if cid == CID_SIGNALING => {
                    if let Some((CODE_DISCONNECTION_REQUEST, ident, data)) = parse_command(&payload)
                    {
                        let closed_cid = self.handle_disconnect_request(ident, data)?;
                        if closed_cid == Some(channel.local_cid) {
                            return Err(SerialDriverError::CommandFailed(
                                "peer closed the L2CAP channel".into(),
                            ));
                        }
                    }
                }
                Some((cid, payload)) => {
                    self.stash(cid, payload)?;
                }
                None => {
                    self.check_ertm_retransmit_timer(channel)?;
                }
            }
        }
        Err(SerialDriverError::Malformed(
            "too many L2CAP ERTM rounds while waiting for channel data".into(),
        ))
    }
}

/// Extended Window Size configuration option (Core Spec Vol 3 Part A §5.7).
pub const CONF_OPT_EWS: u8 = 0x07;
/// L2CAP Streaming Mode value in the RFC configuration option.
pub const MODE_STREAMING: u8 = 0x04;
/// Sequence-number modulus when Extended Control Field is negotiated (14-bit).
pub const EXT_SEQ_SPACE: u16 = 16_384;
/// Bitmask for 14-bit extended sequence numbers (`0..=16383`).
pub const EXT_SEQ_MASK: u16 = 0x3FFF;

/// Encodes a 2-byte L2CAP Extended Window Size (`CONF_OPT_EWS`) configuration option.
#[must_use]
pub fn encode_ews_option(window: u16) -> [u8; 4] {
    let clamped = window.clamp(1, EXT_SEQ_MASK);
    let le = clamped.to_le_bytes();
    [CONF_OPT_EWS, 2, le[0], le[1]]
}

/// Decodes a 2-byte L2CAP Extended Window Size value.
///
/// # Errors
/// Returns [`CodecError::InvalidHeader`] if `data.len() != 2` or value is outside `1..=16383`.
pub fn decode_ews_option(data: &[u8]) -> Result<u16, CodecError> {
    let [b0, b1] = *data else {
        return Err(CodecError::InvalidHeader(
            "EWS option must be 2 bytes".into(),
        ));
    };
    let val = u16::from_le_bytes([b0, b1]);
    if val == 0 || val > EXT_SEQ_MASK {
        return Err(CodecError::InvalidHeader(format!(
            "invalid EWS window size {val}; must be 1..={EXT_SEQ_MASK}"
        )));
    }
    Ok(val)
}

/// Decoded 32-bit L2CAP Extended Control Field (Core Spec Vol 3 Part A §3.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtendedCtrl {
    /// Extended I-frame control field (14-bit `tx_seq`, 14-bit `req_seq`, `sar`, `final_bit`).
    IFrame {
        /// Transmit sequence number (`0..=16383`).
        tx_seq: u16,
        /// Request (ack) sequence number (`0..=16383`).
        req_seq: u16,
        /// Segmentation and Reassembly 2-bit code (`0..=3`).
        sar: u8,
        /// Final bit.
        final_bit: bool,
    },
    /// Extended S-frame control field (`super_fn`, 14-bit `req_seq`, `poll`, `final_bit`).
    SFrame {
        /// Supervisory function (`0=RR, 1=REJ, 2=RNR, 3=SREJ`).
        super_fn: u8,
        /// Request (ack) sequence number (`0..=16383`).
        req_seq: u16,
        /// Poll bit.
        poll: bool,
        /// Final bit.
        final_bit: bool,
    },
}

/// Encodes a 32-bit Extended Control Field for an I-frame.
#[must_use]
pub const fn encode_ext_iframe_ctrl(tx_seq: u16, req_seq: u16, sar: u8, final_bit: bool) -> u32 {
    let f = if final_bit { 1u32 << 1 } else { 0 };
    let tx = (tx_seq as u32 & EXT_SEQ_MASK as u32) << 18;
    let s = (sar as u32 & 0x03) << 16;
    let req = (req_seq as u32 & EXT_SEQ_MASK as u32) << 2;
    tx | s | req | f
}

/// Encodes a 32-bit Extended Control Field for an S-frame.
#[must_use]
pub const fn encode_ext_sframe_ctrl(
    super_fn: u8,
    req_seq: u16,
    poll: bool,
    final_bit: bool,
) -> u32 {
    let p = if poll { 1u32 << 18 } else { 0 };
    let s = (super_fn as u32 & 0x03) << 16;
    let req = (req_seq as u32 & EXT_SEQ_MASK as u32) << 2;
    let f = if final_bit { 1u32 << 1 } else { 0 };
    1u32 | p | s | req | f
}

/// Decodes a 32-bit Extended Control Field into [`ExtendedCtrl`].
#[must_use]
pub const fn decode_ext_ctrl(word: u32) -> ExtendedCtrl {
    let final_bit = (word & (1 << 1)) != 0;
    let req_seq = ((word >> 2) & EXT_SEQ_MASK as u32) as u16;
    if word & 1 == 0 {
        ExtendedCtrl::IFrame {
            tx_seq: ((word >> 18) & EXT_SEQ_MASK as u32) as u16,
            req_seq,
            sar: ((word >> 16) & 0x03) as u8,
            final_bit,
        }
    } else {
        ExtendedCtrl::SFrame {
            super_fn: ((word >> 16) & 0x03) as u8,
            req_seq,
            poll: (word & (1 << 18)) != 0,
            final_bit,
        }
    }
}

/// L2CAP Streaming Mode state (Core Spec Vol 3 Part A §2.4 & §8.4):
/// unacknowledged I-frames with SAR segmentation/reassembly, optional FCS-16,
/// and immediate discard of incomplete SDUs upon any sequence-number gap.
pub struct StreamingState {
    next_tx_seq: u16,
    expected_rx_seq: u16,
    extended_control: bool,
    use_fcs: bool,
    /// The SDU length its first segment declared, and what arrived so far.
    reassembly: Option<(usize, Vec<u8>)>,
}

impl StreamingState {
    /// Creates a new Streaming Mode engine.
    #[must_use]
    pub const fn new(extended_control: bool, use_fcs: bool) -> Self {
        Self {
            next_tx_seq: 0,
            expected_rx_seq: 0,
            extended_control,
            use_fcs,
            reassembly: None,
        }
    }

    fn seq_mask(&self) -> u16 {
        if self.extended_control {
            EXT_SEQ_MASK
        } else {
            SEQ_MASK as u16
        }
    }

    /// Segments `sdu` into one or more unacknowledged Streaming Mode I-frame payloads.
    #[must_use]
    pub fn segment(&mut self, sdu: &[u8], max_pdu_payload: usize) -> Vec<Vec<u8>> {
        let ctrl_len = if self.extended_control { 4 } else { 2 };
        let fcs_len = if self.use_fcs { 2 } else { 0 };
        let chunk_cap = max_pdu_payload.saturating_sub(ctrl_len + fcs_len).max(1);
        let chunks: Vec<&[u8]> = if sdu.is_empty() {
            vec![&[]]
        } else {
            sdu.chunks(chunk_cap).collect()
        };
        let total = chunks.len();
        let mut out = Vec::with_capacity(total);
        for (i, chunk) in chunks.into_iter().enumerate() {
            let sar = if total == 1 {
                SAR_UNSEGMENTED
            } else if i == 0 {
                SAR_START
            } else if i + 1 == total {
                SAR_END
            } else {
                SAR_CONTINUE
            };
            let tx_seq = self.next_tx_seq;
            self.next_tx_seq = tx_seq.wrapping_add(1) & self.seq_mask();
            let mut pdu = Vec::with_capacity(ctrl_len + 2 + chunk.len() + fcs_len);
            if self.extended_control {
                pdu.extend_from_slice(&encode_ext_iframe_ctrl(tx_seq, 0, sar, false).to_le_bytes());
            } else {
                let ctrl = (tx_seq << CTRL_TXSEQ_SHIFT) | (u16::from(sar) << CTRL_SAR_SHIFT);
                pdu.extend_from_slice(&ctrl.to_le_bytes());
            }
            if sar == SAR_START {
                let len = u16::try_from(sdu.len()).unwrap_or(u16::MAX);
                pdu.extend_from_slice(&len.to_le_bytes());
            }
            pdu.extend_from_slice(chunk);
            if self.use_fcs {
                let fcs = crc16(0, &pdu);
                pdu.extend_from_slice(&fcs.to_le_bytes());
            }
            out.push(pdu);
        }
        out
    }

    /// Processes an inbound Streaming Mode I-frame. Returns `Ok(Some(sdu))` when
    /// a complete SDU is ready, or `Ok(None)` when awaiting more segments or
    /// discarding after a sequence gap.
    ///
    /// # Errors
    /// Returns [`CodecError::Truncated`] or [`CodecError::InvalidHeader`] on bad framing/FCS,
    /// or if the segments don't add up to the SDU length that the first one declared.
    pub fn receive(&mut self, frame: &[u8]) -> Result<Option<Vec<u8>>, CodecError> {
        let ctrl_len = if self.extended_control { 4 } else { 2 };
        let fcs_len = if self.use_fcs { 2 } else { 0 };
        if frame.len() < ctrl_len + fcs_len {
            return Err(CodecError::Truncated);
        }
        let body_end = frame.len() - fcs_len;
        if self.use_fcs {
            let body = frame.get(..body_end).ok_or(CodecError::Truncated)?;
            let fcs_slice = frame
                .get(body_end..body_end + 2)
                .ok_or(CodecError::Truncated)?;
            let [f0, f1] = *fcs_slice else {
                return Err(CodecError::Truncated);
            };
            let got = u16::from_le_bytes([f0, f1]);
            if crc16(0, body) != got {
                self.reassembly = None;
                return Err(CodecError::InvalidHeader(
                    "streaming frame FCS mismatch".into(),
                ));
            }
        }
        let (tx_seq, sar) = if self.extended_control {
            let hdr = frame.get(0..4).ok_or(CodecError::Truncated)?;
            let [w0, w1, w2, w3] = *hdr else {
                return Err(CodecError::Truncated);
            };
            let word = u32::from_le_bytes([w0, w1, w2, w3]);
            match decode_ext_ctrl(word) {
                ExtendedCtrl::IFrame { tx_seq, sar, .. } => (tx_seq, sar),
                ExtendedCtrl::SFrame { .. } => {
                    return Err(CodecError::InvalidHeader(
                        "unexpected S-frame in Streaming Mode".into(),
                    ));
                }
            }
        } else {
            let hdr = frame.get(0..2).ok_or(CodecError::Truncated)?;
            let [c0, c1] = *hdr else {
                return Err(CodecError::Truncated);
            };
            let ctrl = u16::from_le_bytes([c0, c1]);
            if ctrl & CTRL_FRAME_TYPE_S != 0 {
                return Err(CodecError::InvalidHeader(
                    "unexpected S-frame in Streaming Mode".into(),
                ));
            }
            (
                (ctrl & CTRL_TXSEQ_MASK) >> CTRL_TXSEQ_SHIFT,
                ((ctrl & CTRL_SAR_MASK) >> CTRL_SAR_SHIFT) as u8,
            )
        };

        if tx_seq != self.expected_rx_seq {
            // Streaming Mode discards any incomplete SDU and resynchronizes at tx_seq.
            self.reassembly = None;
        }
        self.expected_rx_seq = tx_seq.wrapping_add(1) & self.seq_mask();

        let payload = frame.get(ctrl_len..body_end).ok_or(CodecError::Truncated)?;
        match sar {
            SAR_UNSEGMENTED => {
                self.reassembly = None;
                Ok(Some(payload.to_vec()))
            }
            SAR_START => {
                let Some((&len, first)) = payload.split_first_chunk() else {
                    self.reassembly = None;
                    return Err(CodecError::Truncated);
                };
                let sdu_len = usize::from(u16::from_le_bytes(len));
                self.reassembly = Some((sdu_len, Vec::new()));
                self.append_segment(first)?;
                Ok(None)
            }
            SAR_CONTINUE => {
                self.append_segment(payload)?;
                Ok(None)
            }
            SAR_END => {
                self.append_segment(payload)?;
                match self.reassembly.take() {
                    Some((sdu_len, sdu)) if sdu.len() < sdu_len => Err(CodecError::InvalidHeader(
                        "streaming SDU is shorter than declared".into(),
                    )),
                    complete => Ok(complete.map(|(_, sdu)| sdu)),
                }
            }
            _ => Err(CodecError::InvalidHeader("invalid SAR code".into())),
        }
    }

    /// Adds a segment to the SDU being reassembled, if there is one, but never
    /// more than it declared: a peer could send continuations forever.
    fn append_segment(&mut self, segment: &[u8]) -> Result<(), CodecError> {
        if let Some((sdu_len, sdu)) = &mut self.reassembly {
            if segment.len() > *sdu_len - sdu.len() {
                self.reassembly = None;
                return Err(CodecError::InvalidHeader(
                    "streaming SDU is longer than declared".into(),
                ));
            }
            sdu.extend_from_slice(segment);
        }
        Ok(())
    }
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
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = mux.connect_channel(PSM_RFCOMM).unwrap();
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
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        assert!(matches!(
            mux.connect_channel(PSM_RFCOMM),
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
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = mux.connect_channel(PSM_RFCOMM).unwrap();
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
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        // The configuration phase will fail/hang past this point since
        // the mock has no more data, but the Connection Request itself
        // (this test's target) was already written before that.
        let _ = mux.connect_channel(PSM_RFCOMM);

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
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = mux.accept_channel(PSM_RFCOMM).unwrap();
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
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = mux.accept_channel(PSM_RFCOMM).unwrap();
        assert_eq!(channel.local_cid, LOCAL_CID);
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
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = mux.connect_channel(PSM_RFCOMM).unwrap();
        assert!(matches!(
            mux.send(&channel, &[0u8; 49]),
            Err(SerialDriverError::Malformed(_))
        ));
        mux.send(&channel, &[0u8; 48]).unwrap();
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
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        assert!(matches!(
            mux.connect_channel(PSM_RFCOMM),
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
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = mux.connect_channel(PSM_RFCOMM).unwrap();
        assert_eq!(mux.recv(&channel).unwrap(), b"hello");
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
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = mux.connect_channel(PSM_RFCOMM).unwrap();
        assert!(matches!(
            mux.recv(&channel),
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
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = mux.connect_channel(PSM_RFCOMM).unwrap();
        mux.disconnect(channel).unwrap();
    }

    #[test]
    fn next_ident_never_returns_zero_and_wraps_past_255() {
        let mut ident = 254u8;
        assert_eq!(next_ident(&mut ident), 255);
        assert_eq!(next_ident(&mut ident), 1);
        assert_eq!(next_ident(&mut ident), 2);
    }

    /// Two channels opened on the same mux get distinct local CIDs, and
    /// data addressed to the second one while `recv` is waiting on the
    /// first gets queued rather than dropped or misdelivered.
    #[test]
    fn two_channels_get_distinct_cids_and_interleaved_data_is_queued_not_dropped() {
        let second_local_cid = LOCAL_CID + 1;
        let second_remote_cid = REMOTE_CID + 1;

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
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(
                    CODE_CONNECTION_RESPONSE,
                    // Each `connect_channel` call starts its own fresh
                    // ident counter (see `connect_channel`'s own `let
                    // mut ident = 0u8`) — this is the second channel's
                    // *first* signaling exchange, so ident=1 again, not
                    // a continuation of the first channel's idents.
                    1,
                    &conn_rsp(second_remote_cid, second_local_cid, CONN_RESULT_SUCCESS),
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
                    &conf_rsp(second_remote_cid, CONF_RESULT_SUCCESS),
                ),
            ),
        ));
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(
                    CODE_CONFIGURATION_REQUEST,
                    10,
                    &conf_req(second_local_cid, None),
                ),
            ),
        ));
        // Data for the second channel arrives before data for the first.
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(second_local_cid, b"second"),
        ));
        inbound.extend_from_slice(&acl_packet(ACL_HANDLE, &l2cap_pdu(LOCAL_CID, b"first")));

        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        let first = mux.connect_channel(PSM_RFCOMM).unwrap();
        let second = mux.connect_channel(PSM_RFCOMM).unwrap();
        assert_eq!(first.local_cid(), LOCAL_CID);
        assert_eq!(second.local_cid(), second_local_cid);

        // Waiting on `first` must queue `second`'s data instead of
        // discarding it, then still find `first`'s data behind it.
        assert_eq!(mux.recv(&first).unwrap(), b"first");
        assert_eq!(mux.recv(&second).unwrap(), b"second");
    }

    /// A Disconnection Request naming a channel *other* than the one a
    /// `recv` call is waiting on must still forget that other channel's
    /// state — not just reply and move on. Regression test for a leak:
    /// the mux only ever forgot a closed channel's stashed inbox when
    /// the closed CID happened to match whatever `recv` call detected
    /// the close, so a channel closed while a *different* channel's
    /// `recv` was in progress kept its inbox entry for the rest of the
    /// mux's lifetime — permanent, unbounded growth as more channels
    /// got opened and closed that way over a long-lived ACL link.
    #[test]
    fn recv_forgets_a_different_channels_state_when_the_peer_closes_it_meanwhile() {
        let second_local_cid = LOCAL_CID + 1;
        let second_remote_cid = REMOTE_CID + 1;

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
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(
                    CODE_CONNECTION_RESPONSE,
                    1,
                    &conn_rsp(second_remote_cid, second_local_cid, CONN_RESULT_SUCCESS),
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
                    &conf_rsp(second_remote_cid, CONF_RESULT_SUCCESS),
                ),
            ),
        ));
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(
                    CODE_CONFIGURATION_REQUEST,
                    10,
                    &conf_req(second_local_cid, None),
                ),
            ),
        ));

        // While a caller waits on `first`, `second` gets some data
        // stashed (queued, per the mux's own documented behavior), and
        // only then does the peer close `second` outright — all before
        // `first`'s own data shows up.
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(second_local_cid, b"stashed"),
        ));
        let mut disconn_req = Vec::new();
        disconn_req.extend_from_slice(&second_local_cid.to_le_bytes());
        disconn_req.extend_from_slice(&second_remote_cid.to_le_bytes());
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(CODE_DISCONNECTION_REQUEST, 20, &disconn_req),
            ),
        ));
        inbound.extend_from_slice(&acl_packet(ACL_HANDLE, &l2cap_pdu(LOCAL_CID, b"first")));

        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        let first = mux.connect_channel(PSM_RFCOMM).unwrap();
        let second = mux.connect_channel(PSM_RFCOMM).unwrap();

        assert_eq!(mux.recv(&first).unwrap(), b"first");
        assert!(!mux.inboxes.contains_key(&second.local_cid()));
    }

    // --- Enhanced Retransmission Mode ---

    thread_local! {
        // Already using the `const { .. }` initializer form clippy's own
        // `missing_const_for_thread_local` lint asks for; it still fires
        // here regardless (a tooling quirk, not a real code issue).
        #[allow(clippy::missing_const_for_thread_local)]
        static FAKE_NOW: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
    }

    fn fake_now() -> Instant {
        FAKE_NOW.with(|c| c.get().unwrap_or_else(Instant::now))
    }

    fn set_fake_now(t: Instant) {
        FAKE_NOW.with(|c| c.set(Some(t)));
    }

    fn advance_fake_clock(by: Duration) {
        let next = fake_now() + by;
        set_fake_now(next);
    }

    #[test]
    fn crc16_matches_the_standard_check_value_for_123456789() {
        // CRC-16/ARC's well-known check value (poly 0x8005 reflected,
        // init 0) — an independent cross-check of the transcribed table
        // beyond self-consistency.
        assert_eq!(crc16(0, b"123456789"), 0xBB3D);
    }

    #[test]
    fn ertm_i_frame_control_field_matches_hand_computed_bits() {
        // TxSeq=5 (bits1-6), ReqSeq=3 (bits8-13), SAR=Start=0b01(bits14-15):
        // control = (5<<1) | (3<<8) | (1<<14) = 0x000A | 0x0300 | 0x4000.
        let frame = encode_i_frame(5, 3, SAR_START, Some(10), b"hi", None);
        let control = u16::from_le_bytes(frame.get(0..2).unwrap().try_into().unwrap());
        assert_eq!(control, 0x430A);
    }

    #[test]
    fn ertm_i_frame_round_trips_through_decode() {
        let frame = encode_i_frame(5, 3, SAR_START, Some(10), b"hello", Some(LOCAL_CID));
        match decode_ertm_frame(&frame, LOCAL_CID, true).unwrap() {
            ErtmFrame::IFrame {
                tx_seq,
                req_seq,
                sar,
                sdu_len,
                payload,
            } => {
                assert_eq!(tx_seq, 5);
                assert_eq!(req_seq, 3);
                assert_eq!(sar, SAR_START);
                assert_eq!(sdu_len, Some(10));
                assert_eq!(payload, b"hello");
            }
            ErtmFrame::SFrame { .. } => unreachable!("expected an I-frame"),
        }
    }

    #[test]
    fn ertm_unsegmented_i_frame_round_trips_without_an_sdu_length() {
        let frame = encode_i_frame(0, 0, SAR_UNSEGMENTED, None, b"x", Some(LOCAL_CID));
        match decode_ertm_frame(&frame, LOCAL_CID, true).unwrap() {
            ErtmFrame::IFrame {
                sar,
                sdu_len,
                payload,
                ..
            } => {
                assert_eq!(sar, SAR_UNSEGMENTED);
                assert_eq!(sdu_len, None);
                assert_eq!(payload, b"x");
            }
            ErtmFrame::SFrame { .. } => unreachable!("expected an I-frame"),
        }
    }

    #[test]
    fn ertm_s_frame_round_trips_through_decode() {
        let frame = encode_s_frame(7, SUPER_SREJ, true, false, Some(LOCAL_CID));
        match decode_ertm_frame(&frame, LOCAL_CID, true).unwrap() {
            ErtmFrame::SFrame {
                req_seq,
                super_type,
                poll,
                final_bit,
            } => {
                assert_eq!(req_seq, 7);
                assert_eq!(super_type, SUPER_SREJ);
                assert!(poll);
                assert!(!final_bit);
            }
            ErtmFrame::IFrame { .. } => unreachable!("expected an S-frame"),
        }
    }

    #[test]
    fn ertm_decode_rejects_a_bad_fcs() {
        let mut frame = encode_i_frame(0, 0, SAR_UNSEGMENTED, None, b"x", Some(LOCAL_CID));
        let last = frame.len() - 1;
        if let Some(b) = frame.get_mut(last) {
            *b ^= 0xFF;
        }
        assert!(matches!(
            decode_ertm_frame(&frame, LOCAL_CID, true),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn connect_channel_ertm_succeeds_when_the_peer_accepts() {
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
        let mut peer_req = Vec::new();
        peer_req.extend_from_slice(&LOCAL_CID.to_le_bytes());
        peer_req.extend_from_slice(&0u16.to_le_bytes());
        peer_req.extend_from_slice(&encode_rfc_option(MODE_ERTM, 63, 3, 2000, 12000, 672));
        peer_req.extend_from_slice(&encode_fcs_option(FCS_CRC16));
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(CODE_CONFIGURATION_REQUEST, 9, &peer_req),
            ),
        ));

        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = mux.connect_channel_ertm(PSM_RFCOMM).unwrap();
        assert!(channel.is_ertm());
        let state = mux.ertm_states.get(&channel.local_cid).unwrap();
        assert_eq!(state.params.tx_window, 63);
        assert_eq!(state.params.max_pdu_size, 672);
    }

    #[test]
    fn connect_channel_ertm_falls_back_to_basic_when_the_peer_declines() {
        const CONF_RESULT_UNACCEPT: u16 = 0x0001;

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
        // Peer declines our ERTM proposal...
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(
                    CODE_CONFIGURATION_RESPONSE,
                    2,
                    &conf_rsp(REMOTE_CID, CONF_RESULT_UNACCEPT),
                ),
            ),
        ));
        // ...and its own request is a plain Basic-mode MTU proposal.
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(CODE_CONFIGURATION_REQUEST, 9, &conf_req(LOCAL_CID, None)),
            ),
        ));
        // Our fallback sends a fresh MTU-only request (ident=3) and
        // needs its own response.
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(
                    CODE_CONFIGURATION_RESPONSE,
                    3,
                    &conf_rsp(REMOTE_CID, CONF_RESULT_SUCCESS),
                ),
            ),
        ));

        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = mux.connect_channel_ertm(PSM_RFCOMM).unwrap();
        assert!(!channel.is_ertm());
        assert!(!mux.ertm_states.contains_key(&channel.local_cid));
    }

    #[test]
    fn accept_channel_ertm_agrees_when_the_peer_proposes_it() {
        let mut peer_req = Vec::new();
        peer_req.extend_from_slice(&LOCAL_CID.to_le_bytes());
        peer_req.extend_from_slice(&0u16.to_le_bytes());
        peer_req.extend_from_slice(&encode_rfc_option(MODE_ERTM, 63, 3, 2000, 12000, 512));
        peer_req.extend_from_slice(&encode_fcs_option(FCS_CRC16));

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
        // Peer answers our own ERTM proposal successfully...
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
        // ...and separately proposes ERTM itself.
        inbound.extend_from_slice(&acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(
                CID_SIGNALING,
                &command(CODE_CONFIGURATION_REQUEST, 9, &peer_req),
            ),
        ));

        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = mux.accept_channel_ertm(PSM_RFCOMM).unwrap();
        assert!(channel.is_ertm());
        let state = mux.ertm_states.get(&channel.local_cid).unwrap();
        assert_eq!(state.params.max_pdu_size, 512);
    }

    fn ertm_channel(local_cid: u16, remote_cid: u16) -> L2capChannel {
        L2capChannel {
            local_cid,
            remote_cid,
            peer_mtu: DEFAULT_MTU,
            ertm: true,
        }
    }

    /// The shape of an inbound frame (from the peer, addressed to our
    /// own `LOCAL_CID`).
    fn ertm_data_frame(payload: &[u8]) -> Vec<u8> {
        acl_packet(ACL_HANDLE, &l2cap_pdu(LOCAL_CID, payload))
    }

    /// The shape of a frame *we* send (addressed to the peer's channel,
    /// `REMOTE_CID`) — what to compare `transport.outbound` against.
    fn ertm_outbound_frame(payload: &[u8]) -> Vec<u8> {
        acl_packet(ACL_HANDLE, &l2cap_pdu(REMOTE_CID, payload))
    }

    /// Installs `params` for a fresh [`ertm_channel`] and points its
    /// clock at [`fake_now`], so retransmission-timer tests can advance
    /// time deterministically via [`advance_fake_clock`] instead of
    /// really sleeping for the 2-12 second windows the Core Spec
    /// defaults use.
    fn install_ertm_state<T: Read + Write>(
        mux: &mut L2capMux<'_, T>,
        channel: &L2capChannel,
        params: ErtmParams,
    ) {
        let mut state = ErtmState::new(params);
        state.clock = fake_now;
        mux.ertm_states.insert(channel.local_cid, state);
    }

    fn default_ertm_params() -> ErtmParams {
        ErtmParams {
            tx_window: DEFAULT_TX_WINDOW,
            max_transmit: DEFAULT_MAX_TRANSMIT,
            max_pdu_size: DEFAULT_MTU,
            fcs_enabled: true,
        }
    }

    #[test]
    fn ertm_send_produces_an_unsegmented_i_frame() {
        let mut transport = MockTransport::new(&[]);
        let mut hci = HciController::new(&mut transport);
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = ertm_channel(LOCAL_CID, REMOTE_CID);
        install_ertm_state(&mut mux, &channel, default_ertm_params());

        mux.send(&channel, b"hello").unwrap();

        let expected = ertm_outbound_frame(&encode_i_frame(
            0,
            0,
            SAR_UNSEGMENTED,
            None,
            b"hello",
            Some(REMOTE_CID),
        ));
        assert_eq!(transport.outbound, expected);
    }

    #[test]
    fn ertm_recv_delivers_an_unsegmented_i_frame_and_acks_it() {
        let inbound = ertm_data_frame(&encode_i_frame(
            0,
            0,
            SAR_UNSEGMENTED,
            None,
            b"pong",
            Some(LOCAL_CID),
        ));
        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = ertm_channel(LOCAL_CID, REMOTE_CID);
        install_ertm_state(&mut mux, &channel, default_ertm_params());

        assert_eq!(mux.recv(&channel).unwrap(), b"pong");

        let expected_ack =
            ertm_outbound_frame(&encode_s_frame(1, SUPER_RR, false, false, Some(REMOTE_CID)));
        assert_eq!(transport.outbound, expected_ack);
    }

    #[test]
    fn ertm_send_segments_a_payload_larger_than_the_max_pdu_size() {
        let mut transport = MockTransport::new(&[]);
        let mut hci = HciController::new(&mut transport);
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = ertm_channel(LOCAL_CID, REMOTE_CID);
        install_ertm_state(
            &mut mux,
            &channel,
            ErtmParams {
                max_pdu_size: 10,
                ..default_ertm_params()
            },
        );

        let payload = vec![0xABu8; 25];
        mux.send(&channel, &payload).unwrap();

        let state = mux.ertm_states.get(&channel.local_cid).unwrap();
        // 10-byte MPU: first segment carries the SDU length prefix (2
        // bytes), so 8 bytes of data; then two more 10-byte-or-less
        // segments to cover the remaining 17 bytes.
        assert_eq!(state.next_tx_seq, 3);
        assert_eq!(state.unacked[0].as_ref().unwrap().sar, SAR_START);
        assert_eq!(state.unacked[0].as_ref().unwrap().sdu_len, Some(25));
        assert_eq!(state.unacked[0].as_ref().unwrap().payload.len(), 8);
        assert_eq!(state.unacked[1].as_ref().unwrap().sar, SAR_CONTINUE);
        assert_eq!(state.unacked[1].as_ref().unwrap().payload.len(), 10);
        assert_eq!(state.unacked[2].as_ref().unwrap().sar, SAR_END);
        assert_eq!(state.unacked[2].as_ref().unwrap().payload.len(), 7);
    }

    #[test]
    fn ertm_recv_reassembles_a_segmented_sdu() {
        let mut inbound = ertm_data_frame(&encode_i_frame(
            0,
            0,
            SAR_START,
            Some(11),
            b"hello ",
            Some(LOCAL_CID),
        ));
        inbound.extend_from_slice(&ertm_data_frame(&encode_i_frame(
            1,
            0,
            SAR_END,
            None,
            b"world",
            Some(LOCAL_CID),
        )));
        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = ertm_channel(LOCAL_CID, REMOTE_CID);
        install_ertm_state(&mut mux, &channel, default_ertm_params());

        assert_eq!(mux.recv(&channel).unwrap(), b"hello world");
    }

    #[test]
    fn ertm_out_of_order_frame_is_buffered_and_triggers_srej() {
        let inbound = ertm_data_frame(&encode_i_frame(
            1,
            0,
            SAR_UNSEGMENTED,
            None,
            b"second",
            Some(LOCAL_CID),
        ));
        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = ertm_channel(LOCAL_CID, REMOTE_CID);
        install_ertm_state(&mut mux, &channel, default_ertm_params());

        // The mock has no data for tx_seq=0 yet, so this times out; the
        // SREJ is what we actually care about here.
        assert!(matches!(
            mux.recv(&channel),
            Err(SerialDriverError::Malformed(_))
        ));

        let state = mux.ertm_states.get(&channel.local_cid).unwrap();
        assert!(state.out_of_order[1].is_some());
        assert_eq!(state.expected_rx_seq, 0);
        let expected_srej = ertm_outbound_frame(&encode_s_frame(
            0,
            SUPER_SREJ,
            false,
            false,
            Some(REMOTE_CID),
        ));
        assert_eq!(transport.outbound, expected_srej);
    }

    /// A second, non-contiguous loss exposed only *after* a cascade
    /// delivery must get its own `SREJ` — otherwise, once the peer has no
    /// more data to send, the connection stalls forever: nothing ever
    /// re-triggers a request for the newly-exposed gap. Sequence: tx_seq
    /// 1, 3, 4 arrive out of order (only tx_seq 0's gap is requested, via
    /// `SREJ(0)`, matching the single documented outstanding SREJ);
    /// tx_seq 0 then arrives, cascading delivery through 0 and 1 and
    /// exposing a fresh gap at 2 — with 3 and 4 already buffered as
    /// concrete evidence 2 was really lost, not merely late.
    #[test]
    fn ertm_new_gap_exposed_by_cascade_gets_its_own_srej() {
        let mut inbound = ertm_data_frame(&encode_i_frame(
            1,
            0,
            SAR_UNSEGMENTED,
            None,
            b"b",
            Some(LOCAL_CID),
        ));
        inbound.extend_from_slice(&ertm_data_frame(&encode_i_frame(
            3,
            0,
            SAR_UNSEGMENTED,
            None,
            b"d",
            Some(LOCAL_CID),
        )));
        inbound.extend_from_slice(&ertm_data_frame(&encode_i_frame(
            4,
            0,
            SAR_UNSEGMENTED,
            None,
            b"e",
            Some(LOCAL_CID),
        )));
        inbound.extend_from_slice(&ertm_data_frame(&encode_i_frame(
            0,
            0,
            SAR_UNSEGMENTED,
            None,
            b"a",
            Some(LOCAL_CID),
        )));
        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = ertm_channel(LOCAL_CID, REMOTE_CID);
        install_ertm_state(&mut mux, &channel, default_ertm_params());

        assert_eq!(mux.recv(&channel).unwrap(), b"a");

        let state = mux.ertm_states.get(&channel.local_cid).unwrap();
        assert_eq!(state.expected_rx_seq, 2);
        assert!(state.out_of_order[3].is_some());
        assert!(state.out_of_order[4].is_some());

        let mut expected = ertm_outbound_frame(&encode_s_frame(
            0,
            SUPER_SREJ,
            false,
            false,
            Some(REMOTE_CID),
        ));
        expected.extend_from_slice(&ertm_outbound_frame(&encode_s_frame(
            2,
            SUPER_SREJ,
            false,
            false,
            Some(REMOTE_CID),
        )));
        assert_eq!(transport.outbound, expected);
    }

    #[test]
    fn ertm_filling_the_missing_frame_delivers_both_in_order() {
        let mut inbound = ertm_data_frame(&encode_i_frame(
            1,
            0,
            SAR_UNSEGMENTED,
            None,
            b"second",
            Some(LOCAL_CID),
        ));
        inbound.extend_from_slice(&ertm_data_frame(&encode_i_frame(
            0,
            0,
            SAR_UNSEGMENTED,
            None,
            b"first",
            Some(LOCAL_CID),
        )));
        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = ertm_channel(LOCAL_CID, REMOTE_CID);
        install_ertm_state(&mut mux, &channel, default_ertm_params());

        assert_eq!(mux.recv(&channel).unwrap(), b"first");
        assert_eq!(mux.recv(&channel).unwrap(), b"second");
        let state = mux.ertm_states.get(&channel.local_cid).unwrap();
        assert_eq!(state.expected_rx_seq, 2);
        assert!(state.out_of_order[1].is_none());
    }

    #[test]
    fn ertm_rej_retransmits_every_outstanding_frame() {
        let inbound = ertm_data_frame(&encode_s_frame(0, SUPER_REJ, false, false, Some(LOCAL_CID)));
        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = ertm_channel(LOCAL_CID, REMOTE_CID);
        install_ertm_state(&mut mux, &channel, default_ertm_params());
        mux.send(&channel, b"one").unwrap();
        mux.send(&channel, b"two").unwrap();

        // The mock runs dry right after the REJ, so recv() times out —
        // the retransmitted frames are what we're checking.
        assert!(matches!(
            mux.recv(&channel),
            Err(SerialDriverError::Malformed(_))
        ));

        let frame_one = ertm_outbound_frame(&encode_i_frame(
            0,
            0,
            SAR_UNSEGMENTED,
            None,
            b"one",
            Some(REMOTE_CID),
        ));
        let frame_two = ertm_outbound_frame(&encode_i_frame(
            1,
            0,
            SAR_UNSEGMENTED,
            None,
            b"two",
            Some(REMOTE_CID),
        ));
        // Sent once each, then the REJ retransmits both again.
        let mut expected = frame_one.clone();
        expected.extend_from_slice(&frame_two);
        expected.extend_from_slice(&frame_one);
        expected.extend_from_slice(&frame_two);
        assert_eq!(transport.outbound, expected);
    }

    #[test]
    fn ertm_srej_retransmits_only_the_named_frame() {
        let inbound = ertm_data_frame(&encode_s_frame(
            0,
            SUPER_SREJ,
            false,
            false,
            Some(LOCAL_CID),
        ));
        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = ertm_channel(LOCAL_CID, REMOTE_CID);
        install_ertm_state(&mut mux, &channel, default_ertm_params());
        mux.send(&channel, b"one").unwrap();
        mux.send(&channel, b"two").unwrap();

        assert!(matches!(
            mux.recv(&channel),
            Err(SerialDriverError::Malformed(_))
        ));

        let frame_one = ertm_outbound_frame(&encode_i_frame(
            0,
            0,
            SAR_UNSEGMENTED,
            None,
            b"one",
            Some(REMOTE_CID),
        ));
        let frame_two = ertm_outbound_frame(&encode_i_frame(
            1,
            0,
            SAR_UNSEGMENTED,
            None,
            b"two",
            Some(REMOTE_CID),
        ));
        // Sent once each, then the SREJ retransmits only tx_seq=0.
        let mut expected = frame_one.clone();
        expected.extend_from_slice(&frame_two);
        expected.extend_from_slice(&frame_one);
        assert_eq!(transport.outbound, expected);
    }

    #[test]
    fn ertm_rr_ack_frees_the_transmit_window() {
        let inbound = ertm_data_frame(&encode_s_frame(2, SUPER_RR, false, false, Some(LOCAL_CID)));
        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = ertm_channel(LOCAL_CID, REMOTE_CID);
        install_ertm_state(
            &mut mux,
            &channel,
            ErtmParams {
                tx_window: 2,
                ..default_ertm_params()
            },
        );
        mux.send(&channel, b"one").unwrap();
        mux.send(&channel, b"two").unwrap();
        assert!(matches!(
            mux.send(&channel, b"three"),
            Err(SerialDriverError::CommandFailed(_))
        ));

        // The RR(ReqSeq=2) acks both outstanding frames; recv() times
        // out afterward since there's no data, but the ack still
        // frees the window for a subsequent send.
        assert!(matches!(
            mux.recv(&channel),
            Err(SerialDriverError::Malformed(_))
        ));
        mux.send(&channel, b"three").unwrap();
        let state = mux.ertm_states.get(&channel.local_cid).unwrap();
        assert!(state.unacked[0].is_none());
        assert!(state.unacked[1].is_none());
        assert!(state.retransmit_deadline.is_none() || state.next_tx_seq != state.ack_seq);
    }

    #[test]
    fn ertm_retransmission_timer_fires_after_the_deadline_and_gives_up_past_max_transmit() {
        let mut transport = MockTransport::new(&[]);
        let mut hci = HciController::new(&mut transport);
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = ertm_channel(LOCAL_CID, REMOTE_CID);
        set_fake_now(Instant::now());
        install_ertm_state(
            &mut mux,
            &channel,
            ErtmParams {
                max_transmit: 1,
                ..default_ertm_params()
            },
        );
        mux.send(&channel, b"one").unwrap();

        // Not yet due: no retransmit (retry count stays 0), just a
        // timeout error from the empty mock (nothing to read, deadline
        // not reached).
        let err = mux.recv(&channel).unwrap_err();
        assert!(matches!(err, SerialDriverError::Malformed(_)));
        assert_eq!(
            mux.ertm_states
                .get(&channel.local_cid)
                .unwrap()
                .total_retries,
            0
        );

        // Past the 2-second default retransmit timeout: one retry
        // allowed (max_transmit=1), so this retransmits once.
        advance_fake_clock(Duration::from_millis(2500));
        let err = mux.recv(&channel).unwrap_err();
        assert!(matches!(err, SerialDriverError::Malformed(_)));
        assert_eq!(
            mux.ertm_states
                .get(&channel.local_cid)
                .unwrap()
                .total_retries,
            1
        );

        // ...and past the deadline again with no ack, the retry budget
        // is exhausted: a hard failure, not another silent retry.
        advance_fake_clock(Duration::from_millis(2500));
        assert!(matches!(
            mux.recv(&channel),
            Err(SerialDriverError::CommandFailed(_))
        ));

        // Sent once initially, then retransmitted exactly once (the
        // single retry `max_transmit=1` allowed) — nothing more, since
        // the second deadline hit failed hard instead of retrying again.
        let frame = ertm_outbound_frame(&encode_i_frame(
            0,
            0,
            SAR_UNSEGMENTED,
            None,
            b"one",
            Some(REMOTE_CID),
        ));
        let mut expected = frame.clone();
        expected.extend_from_slice(&frame);
        assert_eq!(transport.outbound, expected);
    }

    /// Regression test for a leak: once ERTM's own retry budget is
    /// exhausted (the peer has definitively stopped acknowledging),
    /// nothing will ever call `disconnect()` for that channel — there's
    /// no live peer left to complete that handshake with — so the mux
    /// must forget the channel's state itself right there, or it sits
    /// in `ertm_states` for the rest of the mux's lifetime. Same
    /// scenario and setup as
    /// [`ertm_retransmission_timer_fires_after_the_deadline_and_gives_up_past_max_transmit`],
    /// checking the mux's own bookkeeping instead of the wire traffic.
    #[test]
    fn ertm_forgets_channel_state_once_the_peer_stops_acknowledging() {
        let mut transport = MockTransport::new(&[]);
        let mut hci = HciController::new(&mut transport);
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = ertm_channel(LOCAL_CID, REMOTE_CID);
        set_fake_now(Instant::now());
        install_ertm_state(
            &mut mux,
            &channel,
            ErtmParams {
                max_transmit: 1,
                ..default_ertm_params()
            },
        );
        mux.send(&channel, b"one").unwrap();
        assert!(mux.ertm_states.contains_key(&channel.local_cid));

        // First deadline: one retry allowed (max_transmit=1) and taken.
        advance_fake_clock(Duration::from_millis(2500));
        assert!(mux.recv(&channel).is_err());
        assert!(mux.ertm_states.contains_key(&channel.local_cid));

        // Second deadline, still no ack: retry budget exhausted — a
        // hard, unrecoverable failure for this channel.
        advance_fake_clock(Duration::from_millis(2500));
        assert!(matches!(
            mux.recv(&channel),
            Err(SerialDriverError::CommandFailed(_))
        ));

        assert!(!mux.ertm_states.contains_key(&channel.local_cid));
        assert!(!mux.inboxes.contains_key(&channel.local_cid));
    }

    #[test]
    fn ertm_srej_without_final_bit_does_not_advance_ack_seq() {
        let inbound = ertm_data_frame(&encode_s_frame(
            1,
            SUPER_SREJ,
            false,
            false,
            Some(LOCAL_CID),
        ));
        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = ertm_channel(LOCAL_CID, REMOTE_CID);
        install_ertm_state(&mut mux, &channel, default_ertm_params());
        mux.send(&channel, b"one").unwrap();
        mux.send(&channel, b"two").unwrap();

        assert!(matches!(
            mux.recv(&channel),
            Err(SerialDriverError::Malformed(_))
        ));

        let state = mux.ertm_states.get(&channel.local_cid).unwrap();
        // SREJ(F=0) must NOT acknowledge tx_seq=0.
        assert_eq!(state.ack_seq, 0);
        assert!(state.unacked[0].is_some());
    }

    #[test]
    fn ertm_sar_end_length_mismatch_returns_malformed() {
        let mut inbound = ertm_data_frame(&encode_i_frame(
            0,
            0,
            SAR_START,
            Some(10),
            b"hi",
            Some(LOCAL_CID),
        ));
        inbound.extend_from_slice(&ertm_data_frame(&encode_i_frame(
            1,
            0,
            SAR_END,
            None,
            b"!",
            Some(LOCAL_CID),
        )));
        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = ertm_channel(LOCAL_CID, REMOTE_CID);
        install_ertm_state(&mut mux, &channel, default_ertm_params());

        assert!(matches!(
            mux.recv(&channel),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn ertm_recv_drains_stashed_inbox_before_reading_transport() {
        let mut transport = MockTransport::new(&[]);
        let mut hci = HciController::new(&mut transport);
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = ertm_channel(LOCAL_CID, REMOTE_CID);
        install_ertm_state(&mut mux, &channel, default_ertm_params());

        let frame = encode_i_frame(0, 0, SAR_UNSEGMENTED, None, b"stashed", Some(LOCAL_CID));
        mux.stash(channel.local_cid, frame).unwrap();

        assert_eq!(mux.recv(&channel).unwrap(), b"stashed");
    }

    #[test]
    fn configuration_response_writes_remote_cid_as_scid() {
        let mut transport = MockTransport::new(&[]);
        let mut hci = HciController::new(&mut transport);
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        let mut channel = ertm_channel(LOCAL_CID, REMOTE_CID);

        let mut req = Vec::new();
        req.extend_from_slice(&LOCAL_CID.to_le_bytes());
        req.extend_from_slice(&0u16.to_le_bytes());
        assert!(
            mux.handle_configuration_request(&mut channel, 7, &req)
                .unwrap()
        );

        // HCI ACL type (1) + ACL header (4) + L2CAP basic header (4) + signaling header (4) = 13 bytes before SCID.
        let scid = u16::from_le_bytes(transport.outbound.get(13..15).unwrap().try_into().unwrap());
        assert_eq!(scid, REMOTE_CID);
    }

    #[test]
    fn ertm_honors_fcs_disabled_option() {
        let mut transport = MockTransport::new(&[]);
        let mut hci = HciController::new(&mut transport);
        let mut mux = L2capMux::new(&mut hci, ACL_HANDLE);
        let mut channel = ertm_channel(LOCAL_CID, REMOTE_CID);

        let mut req = Vec::new();
        req.extend_from_slice(&LOCAL_CID.to_le_bytes());
        req.extend_from_slice(&0u16.to_le_bytes());
        req.extend_from_slice(&encode_rfc_option(
            MODE_ERTM,
            DEFAULT_TX_WINDOW,
            DEFAULT_MAX_TRANSMIT,
            DEFAULT_RETRANS_TIMEOUT_MS,
            DEFAULT_MONITOR_TIMEOUT_MS,
            DEFAULT_MTU,
        ));
        req.extend_from_slice(&encode_fcs_option(0));

        let (handled, params) = mux
            .handle_ertm_configuration_request(&mut channel, 9, &req)
            .unwrap();
        assert!(handled);
        assert_eq!(params, Some((DEFAULT_TX_WINDOW, DEFAULT_MTU, false)));
    }

    #[test]
    fn extended_control_field_round_trips_14bit_sequences() {
        let word_i = encode_ext_iframe_ctrl(EXT_SEQ_MASK, 1234, SAR_START, true);
        assert_eq!(
            decode_ext_ctrl(word_i),
            ExtendedCtrl::IFrame {
                tx_seq: EXT_SEQ_MASK,
                req_seq: 1234,
                sar: SAR_START,
                final_bit: true,
            }
        );

        let word_s = encode_ext_sframe_ctrl(2, 9999, true, false);
        assert_eq!(
            decode_ext_ctrl(word_s),
            ExtendedCtrl::SFrame {
                super_fn: 2,
                req_seq: 9999,
                poll: true,
                final_bit: false,
            }
        );

        let opt = encode_ews_option(4096);
        assert_eq!(opt[0], CONF_OPT_EWS);
        assert_eq!(decode_ews_option(&opt[2..4]).unwrap(), 4096);
        assert!(decode_ews_option(&[0, 0]).is_err());
    }

    #[test]
    fn streaming_mode_enforces_the_declared_sdu_length() {
        // Basic control field, no FCS: TxSeq in bits 1-6, SAR in bits 14-15.
        let frame = |seq: u16, sar: u8, payload: &[u8]| {
            let mut pdu = ((seq << 1) | (u16::from(sar) << 14)).to_le_bytes().to_vec();
            pdu.extend_from_slice(payload);
            pdu
        };
        let start = frame(0, SAR_START, &[4, 0, b'a']); // declares 4 bytes

        let mut rx = StreamingState::new(false, false);
        assert_eq!(rx.receive(&start).unwrap(), None);
        assert_eq!(rx.receive(&frame(1, SAR_CONTINUE, b"bcd")).unwrap(), None);
        assert!(rx.receive(&frame(2, SAR_CONTINUE, b"e")).is_err());
        assert!(rx.reassembly.is_none());
        // What still follows of the rejected SDU is ignored.
        assert_eq!(rx.receive(&frame(3, SAR_CONTINUE, b"f")).unwrap(), None);
        assert_eq!(rx.receive(&frame(4, SAR_END, b"g")).unwrap(), None);

        for (end, expected) in [
            (&b"bcd"[..], Some(&b"abcd"[..])),
            (b"bc", None),
            (b"bcde", None),
        ] {
            let mut rx = StreamingState::new(false, false);
            assert_eq!(rx.receive(&start).unwrap(), None);
            let got = rx.receive(&frame(1, SAR_END, end)).ok().flatten();
            assert_eq!(got.as_deref(), expected);
            assert!(rx.reassembly.is_none());
        }

        let mut rx = StreamingState::new(false, false);
        assert!(
            rx.receive(&frame(0, SAR_START, &[1, 0, b'a', b'b']))
                .is_err()
        );
    }

    #[test]
    fn streaming_mode_segments_reassembles_and_discards_on_gap() {
        let mut tx = StreamingState::new(true, true);
        let mut rx = StreamingState::new(true, true);

        let payload = b"streaming-l2cap-payload-data-block";
        let frames = tx.segment(payload, 16);
        assert!(frames.len() >= 3);
        let mut got = None;
        for f in &frames {
            if let Some(sdu) = rx.receive(f).unwrap() {
                got = Some(sdu);
            }
        }
        assert_eq!(got.as_deref(), Some(payload.as_slice()));

        // Drop a middle segment -> incomplete SDU is discarded, next unsegmented frame arrives cleanly.
        let bad_frames = tx.segment(b"will-be-dropped-because-gap", 16);
        assert!(bad_frames.len() >= 3);
        assert_eq!(rx.receive(bad_frames.first().unwrap()).unwrap(), None);
        // Skip bad_frames[1] to create a sequence gap.
        assert_eq!(rx.receive(bad_frames.last().unwrap()).unwrap(), None);

        let single = tx.segment(b"ok", 64);
        assert_eq!(
            rx.receive(single.first().unwrap()).unwrap().as_deref(),
            Some(b"ok".as_slice())
        );
    }
}
