//! Bluetooth HCI over the H4 UART transport: the real host-to-controller
//! wire protocol a UART-attached Bluetooth chip speaks (as opposed to the
//! USB/SDIO transports OS Bluetooth stacks usually use). H4 framing itself
//! is a plain length-prefixed byte stream — no byte-stuffing/CRC, unlike
//! Spinel/EZSP. Scope: command/event framing, `HCI_Reset`, ACL connection
//! establishment/teardown (both the initiating and accepting role) and
//! ACL data transfer — enough to carry [`crate::l2cap`]/[`crate::rfcomm`]
//! traffic. Anything else goes through [`HciController::send_command`]
//! directly with your own opcode.
//!
//! Verified against the Linux kernel's own Bluetooth stack —
//! `include/net/bluetooth/hci.h` for every struct/constant referenced
//! below (`hci_acl_hdr`, `hci_cp_create_conn`, `hci_ev_conn_complete`,
//! `hci_ev_conn_request`, `hci_cp_accept_conn_req`, `hci_cp_disconnect`,
//! `hci_ev_disconn_complete`, the `ACL_*` packet-boundary flags), and
//! `include/net/bluetooth/bluetooth.h` (`bdaddr_t`) plus
//! `net/bluetooth/lib.c`'s `baswap()` for [`BdAddr`]'s wire byte order.

use std::io::{ErrorKind, Read, Write};

use crate::error::SerialDriverError;

const PACKET_COMMAND: u8 = 0x01;
const PACKET_ACL_DATA: u8 = 0x02;
const PACKET_SCO_DATA: u8 = 0x03;
const PACKET_EVENT: u8 = 0x04;

/// HCI `Command Complete` event code.
pub const EVENT_COMMAND_COMPLETE: u8 = 0x0E;
/// HCI `Command Status` event code.
pub const EVENT_COMMAND_STATUS: u8 = 0x0F;

/// OGF 0x03 (Host Control) / OCF 0x0003.
pub const OPCODE_RESET: u16 = 0x0C03;

/// OGF 0x01 (Link Control) / OCF 0x005.
pub const OPCODE_CREATE_CONNECTION: u16 = 0x0405;
/// OGF 0x01 (Link Control) / OCF 0x009.
pub const OPCODE_ACCEPT_CONNECTION_REQUEST: u16 = 0x0409;
/// OGF 0x01 (Link Control) / OCF 0x006.
pub const OPCODE_DISCONNECT: u16 = 0x0406;

/// `HCI_Connection_Complete` event code.
pub const EVENT_CONNECTION_COMPLETE: u8 = 0x03;
/// `HCI_Connection_Request` event code.
pub const EVENT_CONNECTION_REQUEST: u8 = 0x04;
/// `HCI_Disconnection_Complete` event code.
pub const EVENT_DISCONNECTION_COMPLETE: u8 = 0x05;

/// `link_type` value for an ACL link, as reported in
/// `HCI_Connection_Complete`/`HCI_Connection_Request` (SCO is `0x00`,
/// eSCO `0x02`).
pub const LINK_TYPE_ACL: u8 = 0x01;

/// `HCI_Disconnect`'s `reason` byte for "connection terminated by local
/// host" (Bluetooth Core Spec error code `0x13`) — the ordinary reason
/// for a caller-initiated disconnect.
pub const REASON_REMOTE_USER_TERMINATED: u8 = 0x13;

/// A permissive "allow every standard BR packet type" mask for
/// `HCI_Create_Connection`'s `packet_type` field (Bluetooth Core Spec
/// Vol 2 Part E §7.1.5) — the value real host stacks commonly send
/// verbatim. Unlike every other constant in this module, this one's
/// exact bit semantics (several of its bits are *exclusion* bits — set
/// means "may NOT use this packet type" — a legacy quirk) aren't
/// verified against the kernel source directly: the real call site
/// lives in `hci_conn.c`/`hci_sync.c`, outside this crate's own
/// research pass. It has no bearing on L2CAP/RFCOMM correctness above
/// it either way — only which over-the-air packet types the
/// controller's link layer may pick — so treat it as a reasonable
/// default to override, not a verified-correct constant.
pub const ACL_PACKET_TYPE_ANY: u16 = 0xcc18;

/// Page scan repetition mode `R1` (Bluetooth Core Spec Vol 3 Part C
/// §8.3.1) — the common value in practice. Same confidence caveat as
/// [`ACL_PACKET_TYPE_ANY`]: a precise value would normally come from a
/// fresh Inquiry Result for the target device, which this crate doesn't
/// implement (discovery is out of scope — connecting requires already
/// knowing the peer's [`BdAddr`]).
pub const PAGE_SCAN_REPETITION_MODE_R1: u8 = 0x01;

/// Bounds how many non-matching packets `read_event`/`read_acl_fragment`
/// skip, and how many unrelated events the connection-management calls
/// skip, so a device streaming irrelevant-but-well-formed traffic
/// forever can't hang a caller indefinitely.
const MAX_SKIPPED_PACKETS: u32 = 256;

/// Bounds how many HCI ACL fragments [`HciController::read_l2cap_pdu`]
/// accumulates for one L2CAP PDU before giving up — a well-behaved
/// peer's PDU is done in a handful of fragments even at the smallest
/// realistic ACL buffer size; this guards against a peer that never
/// stops sending continuation fragments.
const MAX_ACL_FRAGMENTS: u32 = 512;

/// A Bluetooth device address. Stored in wire order — least significant
/// byte first, the reverse of the human-readable `AA:BB:CC:DD:EE:FF`
/// convention — matching `bdaddr_t` (`include/net/bluetooth/bluetooth.h`)
/// in the Linux kernel's own Bluetooth stack; `net/bluetooth/lib.c`'s
/// `baswap()` exists specifically to convert between this order and the
/// human-readable one, confirming the two are genuinely different.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BdAddr(pub [u8; 6]);

impl std::fmt::Display for BdAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let [b0, b1, b2, b3, b4, b5] = self.0;
        write!(f, "{b5:02X}:{b4:02X}:{b3:02X}:{b2:02X}:{b1:02X}:{b0:02X}")
    }
}

/// ACL Packet Boundary flag: continuation of an earlier fragment.
const ACL_PB_CONT: u8 = 0x01;
/// ACL Packet Boundary flag: first (and, for a single-fragment PDU,
/// only) fragment, automatically flushable — what this crate uses for
/// every send, since it never host-side-fragments an outbound payload
/// (see [`HciController::send_acl_data`]'s doc).
const ACL_PB_START: u8 = 0x02;

/// Packs a 12-bit connection handle and a 2-bit Packet Boundary flag
/// into the little-endian first word of an HCI ACL Data packet header
/// (`hci_handle_pack` in the kernel). The Broadcast flag (the packed
/// word's other 2 bits) is always `0` — this crate only ever sends
/// point-to-point, never broadcast, ACL data.
fn acl_pack_handle(handle: u16, pb: u8) -> u16 {
    (handle & 0x0FFF) | (u16::from(pb) << 12)
}

/// Reverses [`acl_pack_handle`]'s packing (ignoring the Broadcast bits,
/// which this crate never acts on for received data either).
fn acl_unpack_handle(word: u16) -> (u16, u8) {
    (word & 0x0FFF, ((word >> 12) & 0b11) as u8)
}

fn map_io_err(e: std::io::Error) -> SerialDriverError {
    match e.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::UnexpectedEof => {
            SerialDriverError::Timeout
        }
        _ => SerialDriverError::CommandFailed(e.to_string()),
    }
}

fn validate_handle(handle: u16) -> Result<(), SerialDriverError> {
    if handle > 0x0FFF {
        return Err(SerialDriverError::Malformed(format!(
            "HCI connection handle {handle:#06x} exceeds 12-bit range (0x0FFF)"
        )));
    }
    Ok(())
}

/// A real HCI-over-H4 driver over any `Read + Write` UART-like transport.
pub struct HciController<T> {
    io: T,
}

impl<T: Read + Write> HciController<T> {
    /// Wraps an already-open transport in an HCI-over-H4 session.
    pub fn new(io: T) -> Self {
        Self { io }
    }

    fn read_byte(&mut self) -> Result<u8, SerialDriverError> {
        let mut b = [0u8; 1];
        let n = self.io.read(&mut b).map_err(map_io_err)?;
        if n == 0 {
            return Err(SerialDriverError::Timeout);
        }
        Ok(b[0])
    }

    /// Sends a raw HCI command with the given opcode and parameters.
    pub fn send_command(&mut self, opcode: u16, params: &[u8]) -> Result<(), SerialDriverError> {
        if params.len() > u8::MAX as usize {
            return Err(SerialDriverError::Malformed(
                "HCI command params exceed 255 bytes".into(),
            ));
        }
        let mut pkt = vec![PACKET_COMMAND];
        pkt.extend_from_slice(&opcode.to_le_bytes());
        pkt.push(params.len() as u8);
        pkt.extend_from_slice(params);
        self.io.write_all(&pkt).map_err(map_io_err)?;
        self.io.flush().map_err(map_io_err)
    }

    fn discard_bytes(&mut self, mut remaining: usize) -> Result<(), SerialDriverError> {
        let mut scratch = [0u8; 64];
        while remaining > 0 {
            let chunk = remaining.min(scratch.len());
            let buf = scratch.get_mut(..chunk).expect("chunk <= scratch.len()");
            self.io.read_exact(buf).map_err(map_io_err)?;
            remaining -= chunk;
        }
        Ok(())
    }

    /// Consumes the remainder of a non-matching H4 packet so the next
    /// packet-type indicator read stays aligned to a frame boundary.
    fn skip_non_matching_packet(&mut self, packet_type: u8) -> Result<(), SerialDriverError> {
        match packet_type {
            PACKET_EVENT => {
                let _code = self.read_byte()?;
                let len = usize::from(self.read_byte()?);
                self.discard_bytes(len)
            }
            PACKET_ACL_DATA => {
                let _h0 = self.read_byte()?;
                let _h1 = self.read_byte()?;
                let l0 = self.read_byte()?;
                let l1 = self.read_byte()?;
                let len = usize::from(u16::from_le_bytes([l0, l1]));
                self.discard_bytes(len)
            }
            PACKET_SCO_DATA => {
                let _h0 = self.read_byte()?;
                let _h1 = self.read_byte()?;
                let len = usize::from(self.read_byte()?);
                self.discard_bytes(len)
            }
            _ => Err(SerialDriverError::Malformed(format!(
                "unexpected H4 packet type {packet_type:#04x}"
            ))),
        }
    }

    /// Reads the next HCI event, skipping any other packet types (ACL/SCO
    /// data) that arrive first.
    pub fn read_event(&mut self) -> Result<(u8, Vec<u8>), SerialDriverError> {
        for _ in 0..MAX_SKIPPED_PACKETS {
            let packet_type = self.read_byte()?;
            if packet_type != PACKET_EVENT {
                self.skip_non_matching_packet(packet_type)?;
                continue;
            }
            let event_code = self.read_byte()?;
            let len = self.read_byte()? as usize;
            let mut params = vec![0u8; len];
            self.io.read_exact(&mut params).map_err(map_io_err)?;
            return Ok((event_code, params));
        }
        Err(SerialDriverError::Malformed(
            "too many non-event HCI packets".into(),
        ))
    }

    /// Sends `HCI_Reset` and waits for its Command Complete event. Returns
    /// the status byte (`0x00` = success).
    pub fn reset(&mut self) -> Result<u8, SerialDriverError> {
        self.send_command(OPCODE_RESET, &[])?;
        for _ in 0..MAX_SKIPPED_PACKETS {
            let (code, params) = self.read_event()?;
            if code != EVENT_COMMAND_COMPLETE || params.len() < 4 {
                continue;
            }
            let Some(&[b1, b2]) = params.get(1..3) else {
                continue;
            };
            let opcode = u16::from_le_bytes([b1, b2]);
            if opcode != OPCODE_RESET {
                continue;
            }
            let Some(&status) = params.get(3) else {
                continue;
            };
            return Ok(status);
        }
        Err(SerialDriverError::Malformed(
            "too many unrelated HCI events".into(),
        ))
    }

    /// Sends `HCI_Create_Connection` for `bdaddr` and blocks for the
    /// resulting `HCI_Connection_Complete`, returning the new
    /// connection handle. `packet_type`/`page_scan_repetition_mode` are
    /// almost always [`ACL_PACKET_TYPE_ANY`]/[`PAGE_SCAN_REPETITION_MODE_R1`]
    /// — exposed as parameters rather than hardcoded since a caller
    /// with a fresher Inquiry Result for `bdaddr` should use its actual
    /// reported values.
    pub fn create_connection(
        &mut self,
        bdaddr: BdAddr,
        packet_type: u16,
        page_scan_repetition_mode: u8,
    ) -> Result<u16, SerialDriverError> {
        let mut params = Vec::with_capacity(13);
        params.extend_from_slice(&bdaddr.0);
        params.extend_from_slice(&packet_type.to_le_bytes());
        params.push(page_scan_repetition_mode);
        params.push(0); // reserved (`pscan_mode` in the kernel struct)
        params.extend_from_slice(&0u16.to_le_bytes()); // clock_offset: none known
        params.push(0); // allow_role_switch: no
        self.send_command(OPCODE_CREATE_CONNECTION, &params)?;
        self.wait_for_connection_complete(bdaddr, OPCODE_CREATE_CONNECTION)
    }

    /// Waits for an incoming `HCI_Connection_Request` (an ACL one —
    /// SCO/eSCO requests are ignored, this crate doesn't handle audio
    /// links), accepts it via `HCI_Accept_Connection_Request` with the
    /// given `role` (`0` = master, `1` = slave), and blocks for the
    /// resulting `HCI_Connection_Complete`. Returns the peer's address
    /// and the new connection handle.
    pub fn accept_connection_request(
        &mut self,
        role: u8,
    ) -> Result<(BdAddr, u16), SerialDriverError> {
        let bdaddr = self.wait_for_connection_request()?;

        let mut params = Vec::with_capacity(7);
        params.extend_from_slice(&bdaddr.0);
        params.push(role);
        self.send_command(OPCODE_ACCEPT_CONNECTION_REQUEST, &params)?;

        let handle = self.wait_for_connection_complete(bdaddr, OPCODE_ACCEPT_CONNECTION_REQUEST)?;
        Ok((bdaddr, handle))
    }

    fn wait_for_connection_request(&mut self) -> Result<BdAddr, SerialDriverError> {
        for _ in 0..MAX_SKIPPED_PACKETS {
            let (code, params) = self.read_event()?;
            if code != EVENT_CONNECTION_REQUEST {
                continue;
            }
            let Some(addr_bytes) = params.get(0..6) else {
                continue;
            };
            let Some(&link_type) = params.get(9) else {
                continue;
            };
            if link_type != LINK_TYPE_ACL {
                continue;
            }
            return Ok(BdAddr(
                addr_bytes
                    .try_into()
                    .expect("range of width 6, checked above"),
            ));
        }
        Err(SerialDriverError::Malformed(
            "too many unrelated HCI events waiting for a Connection Request".into(),
        ))
    }

    fn wait_for_connection_complete(
        &mut self,
        bdaddr: BdAddr,
        command_opcode: u16,
    ) -> Result<u16, SerialDriverError> {
        for _ in 0..MAX_SKIPPED_PACKETS {
            let (code, event_params) = self.read_event()?;
            if code == EVENT_COMMAND_STATUS {
                if let (Some(&status), Some(&[o0, o1])) =
                    (event_params.first(), event_params.get(2..4))
                    && u16::from_le_bytes([o0, o1]) == command_opcode
                    && status != 0
                {
                    return Err(SerialDriverError::CommandFailed(format!(
                        "HCI command {command_opcode:#06x} failed with status {status:#04x}"
                    )));
                }
                continue;
            }
            if code != EVENT_CONNECTION_COMPLETE {
                continue;
            }
            let Some(&status) = event_params.first() else {
                continue;
            };
            let Some(handle_bytes) = event_params.get(1..3) else {
                continue;
            };
            let Some(addr_bytes) = event_params.get(3..9) else {
                continue;
            };
            if addr_bytes != bdaddr.0 {
                continue; // a different connection's completion, not ours
            }
            if event_params.get(9).copied() != Some(LINK_TYPE_ACL) {
                continue; // only ACL links are supported
            }
            if status != 0 {
                return Err(SerialDriverError::CommandFailed(format!(
                    "connection with {bdaddr} failed with status {status:#04x}"
                )));
            }
            return Ok(u16::from_le_bytes(
                handle_bytes
                    .try_into()
                    .expect("range of width 2, checked above"),
            ));
        }
        Err(SerialDriverError::Malformed(
            "too many unrelated HCI events waiting for Connection Complete".into(),
        ))
    }

    /// Sends `HCI_Disconnect` for `handle` and blocks for the matching
    /// `HCI_Disconnection_Complete`. `reason` is usually
    /// [`REASON_REMOTE_USER_TERMINATED`].
    pub fn disconnect(&mut self, handle: u16, reason: u8) -> Result<(), SerialDriverError> {
        validate_handle(handle)?;
        let mut params = Vec::with_capacity(3);
        params.extend_from_slice(&handle.to_le_bytes());
        params.push(reason);
        self.send_command(OPCODE_DISCONNECT, &params)?;

        for _ in 0..MAX_SKIPPED_PACKETS {
            let (code, event_params) = self.read_event()?;
            if code == EVENT_COMMAND_STATUS {
                if let (Some(&status), Some(&[o0, o1])) =
                    (event_params.first(), event_params.get(2..4))
                    && u16::from_le_bytes([o0, o1]) == OPCODE_DISCONNECT
                    && status != 0
                {
                    return Err(SerialDriverError::CommandFailed(format!(
                        "disconnect handle {handle:#06x} failed with status {status:#04x}"
                    )));
                }
                continue;
            }
            if code != EVENT_DISCONNECTION_COMPLETE {
                continue;
            }
            let Some(handle_bytes) = event_params.get(1..3) else {
                continue;
            };
            if u16::from_le_bytes(handle_bytes.try_into().expect("range of width 2")) != handle {
                continue;
            }
            let status = event_params.first().copied().unwrap_or(0xFF);
            if status != 0 {
                return Err(SerialDriverError::CommandFailed(format!(
                    "disconnect handle {handle:#06x} failed with status {status:#04x}"
                )));
            }
            return Ok(());
        }
        Err(SerialDriverError::Malformed(
            "too many unrelated HCI events waiting for Disconnection Complete".into(),
        ))
    }

    /// Sends `payload` as a single, unfragmented HCI ACL Data packet on
    /// `handle`. This crate never splits an outbound payload across
    /// multiple ACL packets (host-side fragmentation) — every payload it
    /// ever sends (L2CAP signaling PDUs, RFCOMM control/data frames) is
    /// small enough to fit within any real controller's ACL buffer size;
    /// a real peer's own fragmented sends are still received and
    /// reassembled correctly by [`Self::read_l2cap_pdu`].
    pub fn send_acl_data(&mut self, handle: u16, payload: &[u8]) -> Result<(), SerialDriverError> {
        validate_handle(handle)?;
        let len: u16 = payload.len().try_into().map_err(|_| {
            SerialDriverError::Malformed(format!(
                "ACL payload {} bytes exceeds the 16-bit Data Total Length field",
                payload.len()
            ))
        })?;
        let mut pkt = vec![PACKET_ACL_DATA];
        pkt.extend_from_slice(&acl_pack_handle(handle, ACL_PB_START).to_le_bytes());
        pkt.extend_from_slice(&len.to_le_bytes());
        pkt.extend_from_slice(payload);
        self.io.write_all(&pkt).map_err(map_io_err)?;
        self.io.flush().map_err(map_io_err)
    }

    /// Reads one raw ACL Data fragment: `(handle, packet_boundary_flag,
    /// payload)`. Skips any other packet type (HCI events) that arrives
    /// first — the same simplification [`Self::read_event`] makes in
    /// the other direction (see its doc comment). A caller that needs
    /// to react to HCI events while an L2CAP/RFCOMM exchange is in
    /// progress has to poll both explicitly; neither call surfaces the
    /// other's packet type.
    fn read_acl_fragment(&mut self) -> Result<(u16, u8, Vec<u8>), SerialDriverError> {
        for _ in 0..MAX_SKIPPED_PACKETS {
            let packet_type = self.read_byte()?;
            if packet_type != PACKET_ACL_DATA {
                self.skip_non_matching_packet(packet_type)?;
                continue;
            }
            let b0 = self.read_byte()?;
            let b1 = self.read_byte()?;
            let (handle, pb) = acl_unpack_handle(u16::from_le_bytes([b0, b1]));
            let l0 = self.read_byte()?;
            let l1 = self.read_byte()?;
            let len = usize::from(u16::from_le_bytes([l0, l1]));
            let mut payload = vec![0u8; len];
            self.io.read_exact(&mut payload).map_err(map_io_err)?;
            return Ok((handle, pb, payload));
        }
        Err(SerialDriverError::Malformed(
            "too many non-ACL-data HCI packets".into(),
        ))
    }

    /// Reads one complete L2CAP Basic-mode PDU (its own 4-byte
    /// Length+CID header, plus that many bytes of payload) off the ACL
    /// data channel for `expected_handle`, reassembling it from however
    /// many HCI ACL fragments it arrived as. The L2CAP length field in
    /// the first fragment is what actually determines when reassembly
    /// is complete — HCI's own framing alone only says "this starts a
    /// new PDU" or "this continues one," never "this is the last
    /// fragment." ACL traffic for a different connection handle is
    /// skipped rather than treated as an error.
    pub fn read_l2cap_pdu(&mut self, expected_handle: u16) -> Result<Vec<u8>, SerialDriverError> {
        validate_handle(expected_handle)?;
        let mut buf: Vec<u8> = Vec::new();
        let mut target_len: Option<usize> = None;

        for _ in 0..MAX_ACL_FRAGMENTS {
            let (handle, pb, fragment) = self.read_acl_fragment()?;
            if handle != expected_handle {
                continue;
            }

            match target_len {
                None => {
                    if pb == ACL_PB_CONT {
                        continue; // a stray continuation with nothing to continue
                    }
                    let Some(len_bytes) = fragment.get(0..2) else {
                        return Err(SerialDriverError::Malformed(
                            "ACL fragment too short to contain an L2CAP header".into(),
                        ));
                    };
                    let l2cap_len = u16::from_le_bytes(
                        len_bytes
                            .try_into()
                            .expect("range of width 2, checked above"),
                    );
                    target_len = Some(4 + usize::from(l2cap_len));
                    buf = fragment;
                }
                Some(_) => {
                    if pb != ACL_PB_CONT {
                        return Err(SerialDriverError::Malformed(
                            "a new ACL PDU started before the previous one finished \
                             reassembling"
                                .into(),
                        ));
                    }
                    buf.extend_from_slice(&fragment);
                }
            }

            if let Some(target) = target_len {
                if buf.len() > target {
                    return Err(SerialDriverError::Malformed(format!(
                        "L2CAP PDU reassembly overflow: expected {target} bytes, got {}",
                        buf.len()
                    )));
                }
                if buf.len() == target {
                    return Ok(buf);
                }
            }
        }
        Err(SerialDriverError::Malformed(
            "too many ACL fragments for one L2CAP PDU".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serial_transport::mock::MockTransport;

    fn command_complete(opcode: u16, status: u8) -> Vec<u8> {
        let mut params = vec![1u8]; // num_hci_command_packets
        params.extend_from_slice(&opcode.to_le_bytes());
        params.push(status);
        let mut pkt = vec![PACKET_EVENT, EVENT_COMMAND_COMPLETE, params.len() as u8];
        pkt.extend_from_slice(&params);
        pkt
    }

    #[test]
    fn reset_parses_command_complete_status() {
        let mut hci = HciController::new(MockTransport::new(&command_complete(OPCODE_RESET, 0x00)));
        assert_eq!(hci.reset().unwrap(), 0x00);
    }

    #[test]
    fn reset_reports_nonzero_status() {
        let mut hci = HciController::new(MockTransport::new(&command_complete(OPCODE_RESET, 0x01)));
        assert_eq!(hci.reset().unwrap(), 0x01);
    }

    #[test]
    fn reset_skips_unrelated_command_complete_events() {
        let mut inbound = command_complete(0x1234, 0x00); // unrelated opcode
        inbound.extend_from_slice(&command_complete(OPCODE_RESET, 0x00));
        let mut hci = HciController::new(MockTransport::new(&inbound));
        assert_eq!(hci.reset().unwrap(), 0x00);
    }

    #[test]
    fn reset_gives_up_after_too_many_unrelated_events() {
        let mut inbound = Vec::new();
        for _ in 0..=MAX_SKIPPED_PACKETS {
            inbound.extend_from_slice(&command_complete(0x1234, 0x00));
        }
        let mut hci = HciController::new(MockTransport::new(&inbound));
        assert!(matches!(hci.reset(), Err(SerialDriverError::Malformed(_))));
    }

    #[test]
    fn read_event_gives_up_after_too_many_non_event_packets() {
        let one_acl = acl_packet(
            0x0042,
            ACL_PB_START,
            &[PACKET_EVENT, EVENT_COMMAND_COMPLETE, 0],
        );
        let mut noise = Vec::new();
        for _ in 0..=MAX_SKIPPED_PACKETS {
            noise.extend_from_slice(&one_acl);
        }
        let mut hci = HciController::new(MockTransport::new(&noise));
        assert!(matches!(
            hci.read_event(),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn read_event_rejects_unknown_h4_packet_type() {
        let mut hci = HciController::new(MockTransport::new(&[0xFF]));
        assert!(matches!(
            hci.read_event(),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn read_event_skips_preceding_acl_packet_containing_event_type_bytes_in_payload() {
        // Without draining the ACL packet's body, the embedded 0x04
        // (PACKET_EVENT) inside its payload would be mistaken for a real
        // Command Complete event with status 0x99.
        let spoof = acl_packet(
            0x0042,
            ACL_PB_START,
            &[PACKET_EVENT, EVENT_COMMAND_COMPLETE, 4, 1, 0x03, 0x0C, 0x99],
        );
        let mut inbound = spoof;
        inbound.extend_from_slice(&command_complete(OPCODE_RESET, 0x00));
        let mut hci = HciController::new(MockTransport::new(&inbound));
        assert_eq!(hci.reset().unwrap(), 0x00);
    }

    #[test]
    fn read_l2cap_pdu_skips_interleaved_hci_events_containing_acl_type_bytes() {
        let pdu = l2cap_pdu(0x0040, b"a longer payload split across fragments");
        let (first, rest) = pdu.split_at(10);
        let mut inbound = acl_packet(0x0042, ACL_PB_START, first);
        // Event whose opcode (0x0202) and status (0x02) contain PACKET_ACL_DATA bytes.
        inbound.extend_from_slice(&command_complete(0x0202, 0x02));
        inbound.extend_from_slice(&acl_packet(0x0042, ACL_PB_CONT, rest));
        let mut hci = HciController::new(MockTransport::new(&inbound));
        assert_eq!(hci.read_l2cap_pdu(0x0042).unwrap(), pdu);
    }

    #[test]
    fn send_command_writes_h4_framed_packet() {
        let mut transport = MockTransport::new(&command_complete(OPCODE_RESET, 0x00));
        let mut hci = HciController::new(&mut transport);
        hci.send_command(OPCODE_RESET, &[]).unwrap();
        assert_eq!(transport.outbound, vec![PACKET_COMMAND, 0x03, 0x0C, 0x00]);
    }

    const PEER: BdAddr = BdAddr([0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);

    fn connection_complete(status: u8, handle: u16, bdaddr: BdAddr) -> Vec<u8> {
        let mut params = vec![status];
        params.extend_from_slice(&handle.to_le_bytes());
        params.extend_from_slice(&bdaddr.0);
        params.push(LINK_TYPE_ACL);
        params.push(0); // encryption_enabled
        let mut pkt = vec![PACKET_EVENT, EVENT_CONNECTION_COMPLETE, params.len() as u8];
        pkt.extend_from_slice(&params);
        pkt
    }

    fn connection_request(bdaddr: BdAddr, link_type: u8) -> Vec<u8> {
        let mut params = Vec::new();
        params.extend_from_slice(&bdaddr.0);
        params.extend_from_slice(&[0, 0, 0]); // dev_class
        params.push(link_type);
        let mut pkt = vec![PACKET_EVENT, EVENT_CONNECTION_REQUEST, params.len() as u8];
        pkt.extend_from_slice(&params);
        pkt
    }

    fn disconnection_complete(status: u8, handle: u16, reason: u8) -> Vec<u8> {
        let mut params = vec![status];
        params.extend_from_slice(&handle.to_le_bytes());
        params.push(reason);
        let mut pkt = vec![
            PACKET_EVENT,
            EVENT_DISCONNECTION_COMPLETE,
            params.len() as u8,
        ];
        pkt.extend_from_slice(&params);
        pkt
    }

    fn acl_packet(handle: u16, pb: u8, payload: &[u8]) -> Vec<u8> {
        let mut pkt = vec![PACKET_ACL_DATA];
        pkt.extend_from_slice(&acl_pack_handle(handle, pb).to_le_bytes());
        pkt.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        pkt.extend_from_slice(payload);
        pkt
    }

    /// A well-formed L2CAP Basic-mode PDU: 4-byte `len`+`cid` header
    /// (`len` counting only what follows the header) plus `body`.
    fn l2cap_pdu(cid: u16, body: &[u8]) -> Vec<u8> {
        let mut pdu = (body.len() as u16).to_le_bytes().to_vec();
        pdu.extend_from_slice(&cid.to_le_bytes());
        pdu.extend_from_slice(body);
        pdu
    }

    #[test]
    fn create_connection_returns_the_handle_from_a_matching_connection_complete() {
        let mut hci =
            HciController::new(MockTransport::new(&connection_complete(0x00, 0x0042, PEER)));
        let handle = hci
            .create_connection(PEER, ACL_PACKET_TYPE_ANY, PAGE_SCAN_REPETITION_MODE_R1)
            .unwrap();
        assert_eq!(handle, 0x0042);
    }

    #[test]
    fn create_connection_reports_a_nonzero_status_as_an_error() {
        let mut hci =
            HciController::new(MockTransport::new(&connection_complete(0x04, 0x0042, PEER)));
        assert!(matches!(
            hci.create_connection(PEER, ACL_PACKET_TYPE_ANY, PAGE_SCAN_REPETITION_MODE_R1),
            Err(SerialDriverError::CommandFailed(_))
        ));
    }

    #[test]
    fn create_connection_ignores_a_connection_complete_for_a_different_address() {
        let other = BdAddr([0xAA; 6]);
        let mut inbound = connection_complete(0x00, 0x0099, other);
        inbound.extend_from_slice(&connection_complete(0x00, 0x0042, PEER));
        let mut hci = HciController::new(MockTransport::new(&inbound));
        let handle = hci
            .create_connection(PEER, ACL_PACKET_TYPE_ANY, PAGE_SCAN_REPETITION_MODE_R1)
            .unwrap();
        assert_eq!(handle, 0x0042);
    }

    #[test]
    fn create_connection_writes_the_expected_command_parameters() {
        let mut transport = MockTransport::new(&connection_complete(0x00, 0x0042, PEER));
        let mut hci = HciController::new(&mut transport);
        hci.create_connection(PEER, 0xcc18, 0x01).unwrap();
        let mut expected = vec![PACKET_COMMAND, 0x05, 0x04, 13];
        expected.extend_from_slice(&PEER.0);
        expected.extend_from_slice(&0xcc18u16.to_le_bytes());
        expected.push(0x01); // page_scan_repetition_mode
        expected.push(0); // reserved
        expected.extend_from_slice(&0u16.to_le_bytes()); // clock_offset
        expected.push(0); // allow_role_switch
        assert_eq!(transport.outbound, expected);
    }

    #[test]
    fn accept_connection_request_completes_the_full_handshake() {
        let mut inbound = connection_request(PEER, LINK_TYPE_ACL);
        inbound.extend_from_slice(&connection_complete(0x00, 0x0007, PEER));
        let mut hci = HciController::new(MockTransport::new(&inbound));
        let (bdaddr, handle) = hci.accept_connection_request(0).unwrap();
        assert_eq!(bdaddr, PEER);
        assert_eq!(handle, 0x0007);
    }

    #[test]
    fn accept_connection_request_ignores_a_non_acl_link_type() {
        const LINK_TYPE_SCO: u8 = 0x00;
        let mut inbound = connection_request(PEER, LINK_TYPE_SCO);
        inbound.extend_from_slice(&connection_request(PEER, LINK_TYPE_ACL));
        inbound.extend_from_slice(&connection_complete(0x00, 0x0007, PEER));
        let mut hci = HciController::new(MockTransport::new(&inbound));
        let (bdaddr, handle) = hci.accept_connection_request(0).unwrap();
        assert_eq!(bdaddr, PEER);
        assert_eq!(handle, 0x0007);
    }

    #[test]
    fn disconnect_completes_on_a_matching_handle() {
        let mut inbound = disconnection_complete(0x00, 0x0099, REASON_REMOTE_USER_TERMINATED);
        inbound.extend_from_slice(&disconnection_complete(
            0x00,
            0x0042,
            REASON_REMOTE_USER_TERMINATED,
        ));
        let mut hci = HciController::new(MockTransport::new(&inbound));
        // The first event is for an unrelated handle (0x0099); disconnect
        // must keep waiting instead of returning on it.
        hci.disconnect(0x0042, REASON_REMOTE_USER_TERMINATED)
            .unwrap();
    }

    #[test]
    fn send_acl_data_writes_correctly_framed_packet() {
        let mut transport = MockTransport::new(&[]);
        let mut hci = HciController::new(&mut transport);
        hci.send_acl_data(0x0042, &[0xAB, 0xCD]).unwrap();
        assert_eq!(
            transport.outbound,
            acl_packet(0x0042, super::ACL_PB_START, &[0xAB, 0xCD])
        );
    }

    #[test]
    fn read_l2cap_pdu_returns_a_single_fragment_pdu_directly() {
        let pdu = l2cap_pdu(0x0040, b"hello");
        let packet = acl_packet(0x0042, super::ACL_PB_START, &pdu);
        let mut hci = HciController::new(MockTransport::new(&packet));
        assert_eq!(hci.read_l2cap_pdu(0x0042).unwrap(), pdu);
    }

    #[test]
    fn read_l2cap_pdu_reassembles_across_acl_fragments() {
        let pdu = l2cap_pdu(0x0040, b"a longer payload split across fragments");
        let (first, rest) = pdu.split_at(10);
        let mut inbound = acl_packet(0x0042, super::ACL_PB_START, first);
        inbound.extend_from_slice(&acl_packet(0x0042, ACL_PB_CONT, rest));
        let mut hci = HciController::new(MockTransport::new(&inbound));
        assert_eq!(hci.read_l2cap_pdu(0x0042).unwrap(), pdu);
    }

    #[test]
    fn read_l2cap_pdu_skips_traffic_for_a_different_handle() {
        let other_pdu = l2cap_pdu(0x0040, b"not mine");
        let mut inbound = acl_packet(0x0099, super::ACL_PB_START, &other_pdu);
        let pdu = l2cap_pdu(0x0040, b"mine");
        inbound.extend_from_slice(&acl_packet(0x0042, super::ACL_PB_START, &pdu));
        let mut hci = HciController::new(MockTransport::new(&inbound));
        assert_eq!(hci.read_l2cap_pdu(0x0042).unwrap(), pdu);
    }

    #[test]
    fn read_l2cap_pdu_errors_when_a_new_pdu_interrupts_reassembly() {
        let pdu = l2cap_pdu(0x0040, b"a longer payload split across fragments");
        let (first, _rest) = pdu.split_at(10);
        let mut inbound = acl_packet(0x0042, super::ACL_PB_START, first);
        // A fresh START instead of the expected continuation.
        inbound.extend_from_slice(&acl_packet(0x0042, super::ACL_PB_START, b"new"));
        let mut hci = HciController::new(MockTransport::new(&inbound));
        assert!(matches!(
            hci.read_l2cap_pdu(0x0042),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn read_l2cap_pdu_gives_up_after_too_many_fragments() {
        // Declares a huge L2CAP length (0xFFFF) but delivers only 1 byte
        // per fragment, so reassembly never completes within the cap.
        let mut first_header = 0xFFFFu16.to_le_bytes().to_vec();
        first_header.extend_from_slice(&0x0040u16.to_le_bytes());
        let mut inbound = acl_packet(0x0042, super::ACL_PB_START, &first_header);
        for _ in 0..MAX_ACL_FRAGMENTS {
            inbound.extend_from_slice(&acl_packet(0x0042, ACL_PB_CONT, &[0]));
        }
        let mut hci = HciController::new(MockTransport::new(&inbound));
        assert!(matches!(
            hci.read_l2cap_pdu(0x0042),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn bdaddr_display_reverses_wire_order() {
        assert_eq!(PEER.to_string(), "06:05:04:03:02:01");
    }

    #[test]
    fn disconnect_fails_on_nonzero_status() {
        let mut inbound = vec![PACKET_EVENT, EVENT_DISCONNECTION_COMPLETE, 4, 0x12];
        inbound.extend_from_slice(&0x0042u16.to_le_bytes());
        inbound.push(0x16);
        let mut hci = HciController::new(MockTransport::new(&inbound));
        assert!(matches!(
            hci.disconnect(0x0042, REASON_REMOTE_USER_TERMINATED),
            Err(SerialDriverError::CommandFailed(_))
        ));
    }

    #[test]
    fn connect_ignores_non_acl_connection_complete() {
        let mut non_acl = vec![PACKET_EVENT, EVENT_CONNECTION_COMPLETE, 11, 0x00];
        non_acl.extend_from_slice(&0x0099u16.to_le_bytes());
        non_acl.extend_from_slice(&PEER.0);
        non_acl.push(0x00); // SCO link_type
        non_acl.push(0x00);

        let mut acl = vec![PACKET_EVENT, EVENT_CONNECTION_COMPLETE, 11, 0x00];
        acl.extend_from_slice(&0x0042u16.to_le_bytes());
        acl.extend_from_slice(&PEER.0);
        acl.push(LINK_TYPE_ACL);
        acl.push(0x00);

        let mut inbound = non_acl;
        inbound.extend_from_slice(&acl);
        let mut hci = HciController::new(MockTransport::new(&inbound));
        assert_eq!(
            hci.wait_for_connection_complete(PEER, OPCODE_CREATE_CONNECTION)
                .unwrap(),
            0x0042
        );
    }

    #[test]
    fn read_l2cap_pdu_rejects_oversized_reassembly() {
        let mut first_header = 2u16.to_le_bytes().to_vec();
        first_header.extend_from_slice(&0x0040u16.to_le_bytes());
        first_header.extend_from_slice(b"abcde"); // 5 bytes > declared 2
        let inbound = acl_packet(0x0042, super::ACL_PB_START, &first_header);
        let mut hci = HciController::new(MockTransport::new(&inbound));
        assert!(matches!(
            hci.read_l2cap_pdu(0x0042),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn rejects_handle_exceeding_12_bits() {
        let mut hci = HciController::new(MockTransport::new(&[]));
        assert!(matches!(
            hci.send_acl_data(0x1000, b"hi"),
            Err(SerialDriverError::Malformed(_))
        ));
        assert!(matches!(
            hci.disconnect(0x1000, REASON_REMOTE_USER_TERMINATED),
            Err(SerialDriverError::Malformed(_))
        ));
        assert!(matches!(
            hci.read_l2cap_pdu(0x1000),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn create_connection_fails_early_on_nonzero_command_status() {
        let mut pkt = vec![PACKET_EVENT, EVENT_COMMAND_STATUS, 4, 0x0C, 1];
        pkt.extend_from_slice(&OPCODE_CREATE_CONNECTION.to_le_bytes());
        let mut hci = HciController::new(MockTransport::new(&pkt));
        assert!(matches!(
            hci.create_connection(PEER, ACL_PACKET_TYPE_ANY, PAGE_SCAN_REPETITION_MODE_R1),
            Err(SerialDriverError::CommandFailed(_))
        ));
    }
}
