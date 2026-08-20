//! RFCOMM (ETSI TS 07.10 / GSM 07.10, profiled by Bluetooth Core Spec
//! Part F) over an established [`crate::l2cap::L2capChannel`]: the
//! multiplexer control channel (DLCI 0), one data DLC at a time, and the
//! `PN`/`MSC` Multiplexer Control Channel (MCC) commands needed to open
//! one and exchange modem-status signals. Not a full multi-DLC
//! multiplexer — concurrently open data channels, `RPN`/`RLS`/`FCON`/
//! `FCOFF`/`TEST` MCC commands, and steady-state credit replenishment
//! beyond the initial grant are out of scope, the same kind of
//! documented scope limit as [`crate::l2cap`] supporting one dynamic
//! channel per ACL link rather than full multiplexing.
//!
//! Verified against the Linux kernel's own Bluetooth stack —
//! `include/net/bluetooth/rfcomm.h` for every struct/constant referenced
//! below (`RFCOMM_SABM`/`_UA`/`_DM`/`_DISC`/`_UIH`, `RFCOMM_PN`/`_MSC`,
//! `struct rfcomm_pn`, `struct rfcomm_msc`, the `RFCOMM_V24_*` signal
//! bits), and `net/bluetooth/rfcomm/core.c` for the wire-level encoding
//! this header alone doesn't pin down: the Address/Control/MCC-type bit
//! packing macros (`__addr`, `__ctrl`, `__mcc_type`, `__len8`/`__len16`),
//! the FCS-8 table and its per-frame-type coverage (`__fcs`/`__fcs2`),
//! and the credit-based flow control byte values (`0xf0`/`0xe0`) and
//! placement.

use std::io::{Read, Write};

use crate::error::SerialDriverError;
use crate::l2cap::L2capChannel;

const FRAME_SABM: u8 = 0x2f;
const FRAME_DISC: u8 = 0x43;
const FRAME_UA: u8 = 0x63;
const FRAME_DM: u8 = 0x0f;
const FRAME_UIH: u8 = 0xef;

/// Poll/Final bit (Control field, bit 4).
const PF_BIT: u8 = 0x10;

const MCC_PN: u8 = 0x20;
const MCC_MSC: u8 = 0x38;

const V24_RTC: u8 = 0x04;
const V24_RTR: u8 = 0x08;
const V24_DV: u8 = 0x80;

/// A conventional "ready, no flow control asserted" modem-status signal
/// set: Ready To Communicate + Ready To Receive + Data Valid.
const DEFAULT_V24_SIGNALS: u8 = V24_RTC | V24_RTR | V24_DV;

/// `RFCOMM_DEFAULT_CREDITS` (rfcomm.h) — the initial credit grant a `PN`
/// exchange requests/accepts when credit-based flow control is enabled.
const DEFAULT_CREDITS: u8 = 7;

/// `flow_ctrl` value in a `PN` command requesting CBFC (rfcomm/core.c:
/// `rfcomm_send_pn`, confirmed via `rfcomm_apply_pn`'s matching check).
const PN_FLOW_CTRL_CFC_REQUEST: u8 = 0xf0;
/// `flow_ctrl` value in a `PN` response accepting CBFC.
const PN_FLOW_CTRL_CFC_ACCEPT: u8 = 0xe0;

/// Bounds every frame-wait loop in this module so a peer sending
/// well-formed but irrelevant traffic forever can't hang a caller.
const MAX_FRAME_ROUNDS: u32 = 64;

/// `RFCOMM_DEFAULT_MTU`-equivalent for this crate's own `PN` proposals —
/// chosen well under [`crate::l2cap::DEFAULT_MTU`] so an RFCOMM frame
/// (up to 4 bytes of header/FCS overhead) always fits inside one L2CAP
/// SDU once the channel is negotiated.
const DEFAULT_FRAME_MTU: u16 = 667;

/// A server channel number valid per `rfcomm_check_channel()`
/// (rfcomm/core.c: `channel < 1 || channel > 30` is rejected) —
/// RFCOMM server channels are 1-30.
pub fn is_valid_server_channel(channel: u8) -> bool {
    (1..=30).contains(&channel)
}

/// FCS-8: "reversed, 8-bit, poly=0x07" per the kernel's own comment
/// (rfcomm/core.c) — transcribed verbatim from `rfcomm_crc_table` there.
/// Hand-verified against a well-known real capture: the first frame of
/// any RFCOMM session (SABM, DLCI 0, Address=0x03, Control=0x3F,
/// Length=0x01) computes to FCS=0x1C via this exact table (see the
/// `fcs_of_the_canonical_first_sabm_frame` test).
#[rustfmt::skip]
const FCS_TABLE: [u8; 256] = [
    0x00, 0x91, 0xe3, 0x72, 0x07, 0x96, 0xe4, 0x75,
    0x0e, 0x9f, 0xed, 0x7c, 0x09, 0x98, 0xea, 0x7b,
    0x1c, 0x8d, 0xff, 0x6e, 0x1b, 0x8a, 0xf8, 0x69,
    0x12, 0x83, 0xf1, 0x60, 0x15, 0x84, 0xf6, 0x67,
    0x38, 0xa9, 0xdb, 0x4a, 0x3f, 0xae, 0xdc, 0x4d,
    0x36, 0xa7, 0xd5, 0x44, 0x31, 0xa0, 0xd2, 0x43,
    0x24, 0xb5, 0xc7, 0x56, 0x23, 0xb2, 0xc0, 0x51,
    0x2a, 0xbb, 0xc9, 0x58, 0x2d, 0xbc, 0xce, 0x5f,
    0x70, 0xe1, 0x93, 0x02, 0x77, 0xe6, 0x94, 0x05,
    0x7e, 0xef, 0x9d, 0x0c, 0x79, 0xe8, 0x9a, 0x0b,
    0x6c, 0xfd, 0x8f, 0x1e, 0x6b, 0xfa, 0x88, 0x19,
    0x62, 0xf3, 0x81, 0x10, 0x65, 0xf4, 0x86, 0x17,
    0x48, 0xd9, 0xab, 0x3a, 0x4f, 0xde, 0xac, 0x3d,
    0x46, 0xd7, 0xa5, 0x34, 0x41, 0xd0, 0xa2, 0x33,
    0x54, 0xc5, 0xb7, 0x26, 0x53, 0xc2, 0xb0, 0x21,
    0x5a, 0xcb, 0xb9, 0x28, 0x5d, 0xcc, 0xbe, 0x2f,
    0xe0, 0x71, 0x03, 0x92, 0xe7, 0x76, 0x04, 0x95,
    0xee, 0x7f, 0x0d, 0x9c, 0xe9, 0x78, 0x0a, 0x9b,
    0xfc, 0x6d, 0x1f, 0x8e, 0xfb, 0x6a, 0x18, 0x89,
    0xf2, 0x63, 0x11, 0x80, 0xf5, 0x64, 0x16, 0x87,
    0xd8, 0x49, 0x3b, 0xaa, 0xdf, 0x4e, 0x3c, 0xad,
    0xd6, 0x47, 0x35, 0xa4, 0xd1, 0x40, 0x32, 0xa3,
    0xc4, 0x55, 0x27, 0xb6, 0xc3, 0x52, 0x20, 0xb1,
    0xca, 0x5b, 0x29, 0xb8, 0xcd, 0x5c, 0x2e, 0xbf,
    0x90, 0x01, 0x73, 0xe2, 0x97, 0x06, 0x74, 0xe5,
    0x9e, 0x0f, 0x7d, 0xec, 0x99, 0x08, 0x7a, 0xeb,
    0x8c, 0x1d, 0x6f, 0xfe, 0x8b, 0x1a, 0x68, 0xf9,
    0x82, 0x13, 0x61, 0xf0, 0x85, 0x14, 0x66, 0xf7,
    0xa8, 0x39, 0x4b, 0xda, 0xaf, 0x3e, 0x4c, 0xdd,
    0xa6, 0x37, 0x45, 0xd4, 0xa1, 0x30, 0x42, 0xd3,
    0xb4, 0x25, 0x57, 0xc6, 0xb3, 0x22, 0x50, 0xc1,
    0xba, 0x2b, 0x59, 0xc8, 0xbd, 0x2c, 0x5e, 0xcf,
];

/// `__crc`/`__fcs`/`__fcs2` folded generically over however many header
/// bytes matter for this frame type (2 for UIH, 3 for everything else),
/// starting from the kernel's init value `0xff`.
fn fcs_fold(header: &[u8]) -> u8 {
    let mut crc = 0xffu8;
    for &b in header {
        crc = fcs_table_lookup(crc ^ b);
    }
    crc
}

/// A `u8`-derived index is always within `FCS_TABLE`'s 256 entries.
fn fcs_table_lookup(index: u8) -> u8 {
    *FCS_TABLE
        .get(usize::from(index))
        .expect("u8 index is always < 256")
}

fn fcs_byte(header: &[u8]) -> u8 {
    // `0xff - crc` (kernel's own expression); equal to `!crc` for u8.
    0xff - fcs_fold(header)
}

/// `__check_fcs`'s residual constant: folding the received FCS byte
/// itself back through the table always yields `0xcf` for a valid frame.
fn fcs_is_valid(header: &[u8], received_fcs: u8) -> bool {
    let folded = fcs_fold(header);
    fcs_table_lookup(folded ^ received_fcs) == 0xcf
}

/// GSM 07.10 Address field (rfcomm/core.c `__addr`): EA=bit0 (always 1 —
/// this crate never sends extended/multi-byte addressing), C/R=bit1,
/// DLCI=bits2-7.
fn encode_address(dlci: u8, cr: bool) -> u8 {
    ((dlci & 0x3f) << 2) | (u8::from(cr) << 1) | 0x01
}

fn decode_address(byte: u8) -> (u8, bool) {
    ((byte & 0xfc) >> 2, byte & 0x02 != 0)
}

/// Control field (rfcomm/core.c `__ctrl`): frame-type bits (mask
/// `0xef`) with the P/F bit (bit 4) combined in separately.
fn encode_control(frame_type: u8, pf: bool) -> u8 {
    (frame_type & 0xef) | (u8::from(pf) << 4)
}

/// EA-terminated length (rfcomm/core.c `__len8`/`__len16`): 1 byte
/// (`(len << 1) | 1`) for `len <= 127`, else 2 bytes little-endian
/// (`len << 1`, EA bit clear on the first byte).
fn encode_length(len: usize) -> Vec<u8> {
    if len <= 127 {
        vec![((len as u8) << 1) | 1]
    } else {
        (u16::try_from(len).unwrap_or(u16::MAX) << 1)
            .to_le_bytes()
            .to_vec()
    }
}

/// Returns `(value, bytes_consumed)`.
fn decode_length(bytes: &[u8]) -> Option<(usize, usize)> {
    let &b0 = bytes.first()?;
    if b0 & 0x01 != 0 {
        Some((usize::from(b0 >> 1), 1))
    } else {
        let &b1 = bytes.get(1)?;
        Some((usize::from(u16::from_le_bytes([b0, b1]) >> 1), 2))
    }
}

fn too_short() -> SerialDriverError {
    SerialDriverError::Malformed("RFCOMM frame is too short".into())
}

/// A U-frame (SABM/UA/DM/DISC) never carries an information field
/// (GSM 07.10) — its Length is always the 1-byte encoding of zero, and
/// its FCS spans Address+Control+Length (`__fcs2`).
fn encode_u_frame(dlci: u8, cr: bool, frame_type: u8, pf: bool) -> Vec<u8> {
    let addr = encode_address(dlci, cr);
    let ctrl = encode_control(frame_type, pf);
    let len = 0x01u8; // __len8(0)
    let fcs = fcs_byte(&[addr, ctrl, len]);
    vec![addr, ctrl, len, fcs]
}

/// A UIH frame's FCS spans Address+Control only (`__fcs`) — the only
/// frame type this profile ever uses to carry an information field.
fn encode_uih_frame(dlci: u8, cr: bool, pf: bool, info: &[u8]) -> Vec<u8> {
    let addr = encode_address(dlci, cr);
    let ctrl = encode_control(FRAME_UIH, pf);
    let len_bytes = encode_length(info.len());
    let fcs = fcs_byte(&[addr, ctrl]);

    let mut frame = Vec::with_capacity(2 + len_bytes.len() + info.len() + 1);
    frame.push(addr);
    frame.push(ctrl);
    frame.extend_from_slice(&len_bytes);
    frame.extend_from_slice(info);
    frame.push(fcs);
    frame
}

struct DecodedFrame {
    dlci: u8,
    cr: bool,
    frame_type: u8,
    pf: bool,
    info: Vec<u8>,
}

fn decode_frame(bytes: &[u8]) -> Result<DecodedFrame, SerialDriverError> {
    let addr = *bytes.first().ok_or_else(too_short)?;
    let ctrl = *bytes.get(1).ok_or_else(too_short)?;
    let (dlci, cr) = decode_address(addr);
    let pf = ctrl & PF_BIT != 0;
    let frame_type = ctrl & !PF_BIT;

    let len_field = bytes.get(2..).ok_or_else(too_short)?;
    let (info_len, len_size) = decode_length(len_field).ok_or_else(too_short)?;
    if frame_type != FRAME_UIH && info_len != 0 {
        return Err(SerialDriverError::Malformed(
            "a non-UIH RFCOMM frame carried an information field".into(),
        ));
    }

    let info_start = 2 + len_size;
    let info = bytes
        .get(info_start..info_start + info_len)
        .ok_or_else(too_short)?;
    let received_fcs = *bytes.get(info_start + info_len).ok_or_else(too_short)?;

    let fcs_span_end = if frame_type == FRAME_UIH {
        2
    } else {
        info_start
    };
    let fcs_span = bytes.get(0..fcs_span_end).ok_or_else(too_short)?;
    if !fcs_is_valid(fcs_span, received_fcs) {
        return Err(SerialDriverError::Malformed(
            "RFCOMM frame check sequence (FCS) mismatch".into(),
        ));
    }

    Ok(DecodedFrame {
        dlci,
        cr,
        frame_type,
        pf,
        info: info.to_vec(),
    })
}

/// MCC Type field (rfcomm/core.c `__mcc_type`): EA=bit0 (always 1),
/// C/R=bit1 (command vs. response *within* the MCC, independent of the
/// carrying UIH frame's own Address-byte C/R), command type=bits2-7.
fn encode_mcc_type(cr: bool, cmd_type: u8) -> u8 {
    ((cmd_type & 0x3f) << 2) | (u8::from(cr) << 1) | 0x01
}

fn decode_mcc_type(byte: u8) -> (u8, bool) {
    ((byte & 0xfc) >> 2, byte & 0x02 != 0)
}

fn encode_mcc(cr: bool, cmd_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut mcc = vec![encode_mcc_type(cr, cmd_type)];
    mcc.extend_from_slice(&encode_length(payload.len()));
    mcc.extend_from_slice(payload);
    mcc
}

fn decode_mcc(bytes: &[u8]) -> Option<(u8, bool, &[u8])> {
    let &type_byte = bytes.first()?;
    let (cmd_type, cr) = decode_mcc_type(type_byte);
    let (len, len_size) = decode_length(bytes.get(1..)?)?;
    let payload = bytes.get(1 + len_size..1 + len_size + len)?;
    Some((cmd_type, cr, payload))
}

/// `struct rfcomm_pn` (rfcomm.h): DLCI, flow_ctrl, priority, ack_timer
/// (T1), mtu (N1, little-endian), max_retrans (N2), credits — in that
/// exact order. No response-timer (T2) field; the kernel doesn't
/// implement one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PnParams {
    dlci: u8,
    flow_ctrl: u8,
    priority: u8,
    ack_timer: u8,
    mtu: u16,
    max_retrans: u8,
    credits: u8,
}

fn encode_pn(p: PnParams) -> [u8; 8] {
    let mtu = p.mtu.to_le_bytes();
    [
        p.dlci,
        p.flow_ctrl,
        p.priority,
        p.ack_timer,
        mtu[0],
        mtu[1],
        p.max_retrans,
        p.credits,
    ]
}

fn decode_pn(bytes: &[u8]) -> Option<PnParams> {
    let &[
        dlci,
        flow_ctrl,
        priority,
        ack_timer,
        mtu_lo,
        mtu_hi,
        max_retrans,
        credits,
    ] = bytes.get(0..8)?
    else {
        return None;
    };
    Some(PnParams {
        dlci,
        flow_ctrl,
        priority,
        ack_timer,
        mtu: u16::from_le_bytes([mtu_lo, mtu_hi]),
        max_retrans,
        credits,
    })
}

/// `struct rfcomm_msc` (rfcomm.h): the `dlci` field is itself
/// address-byte-shaped (`__addr(1, dlci)`, C/R hardcoded to 1 — this
/// reuses the Address bit layout purely as a convenient encoding, not as
/// a real frame-level C/R indicator), followed by the V.24 signal octet
/// (bit0 forced to 1, matching `rfcomm_send_msc`).
fn encode_msc(dlci: u8, v24_signals: u8) -> [u8; 2] {
    [encode_address(dlci, true), v24_signals | 0x01]
}

fn decode_msc(bytes: &[u8]) -> Option<(u8, u8)> {
    let &[addr_byte, v24_sig] = bytes.get(0..2)? else {
        return None;
    };
    Some((decode_address(addr_byte).0, v24_sig))
}

fn send_frame<T: Read + Write>(
    l2cap: &mut L2capChannel<'_, T>,
    frame: &[u8],
) -> Result<(), SerialDriverError> {
    l2cap.send(frame)
}

fn recv_frame<T: Read + Write>(
    l2cap: &mut L2capChannel<'_, T>,
) -> Result<DecodedFrame, SerialDriverError> {
    let payload = l2cap.recv()?;
    decode_frame(&payload)
}

/// Address-byte C/R (rfcomm/core.c): SABM/DISC (commands) use
/// `s->initiator`, UA/DM (responses to those) use `!s->initiator`, and
/// UIH (data + MCC) fixes it to `s->initiator` for the session's whole
/// lifetime regardless of which side is issuing vs. replying to the MCC
/// command riding inside it (`rfcomm_send_sabm`/`_ua`/`_disc`/`_dm`,
/// `d->addr = __addr(s->initiator, dlci)`).
fn addr_cr(initiator: bool, frame_type: u8) -> bool {
    if frame_type == FRAME_UA || frame_type == FRAME_DM {
        !initiator
    } else {
        initiator
    }
}

/// `__session_dir(s) = s->initiator ? 0x00 : 0x01` (rfcomm/core.c) — the
/// direction bit folded into a data DLCI (`__dlci(dir, chn)`) by
/// whichever side actually originates that channel. This crate only
/// supports the session initiator originating the (single) data
/// channel, so it's always `session_dir(true) = 0` in practice; the
/// acceptor never independently recomputes it — it just echoes back
/// whatever DLCI arrived in the initiator's SABM.
fn session_dir(initiator: bool) -> u8 {
    u8::from(!initiator)
}

fn await_u_frame<T: Read + Write>(
    l2cap: &mut L2capChannel<'_, T>,
    initiator: bool,
    expected_dlci: u8,
    expected_type: u8,
) -> Result<(), SerialDriverError> {
    for _ in 0..MAX_FRAME_ROUNDS {
        let frame = recv_frame(l2cap)?;
        if frame.dlci != expected_dlci {
            continue;
        }
        if frame.frame_type == FRAME_DM {
            return Err(SerialDriverError::CommandFailed(format!(
                "peer rejected DLCI {expected_dlci} with DM"
            )));
        }
        if frame.frame_type != expected_type {
            continue;
        }
        // The peer's own Address-byte C/R is fixed by *their* role
        // (`addr_cr(!initiator, ...)` from our side) — a mismatch means
        // this isn't really a well-formed frame from our peer.
        if frame.cr != addr_cr(!initiator, frame.frame_type) {
            return Err(SerialDriverError::Malformed(format!(
                "RFCOMM frame on DLCI {expected_dlci} has a C/R bit inconsistent with the peer's role"
            )));
        }
        return Ok(());
    }
    Err(SerialDriverError::Malformed(
        "too many unrelated RFCOMM frames".into(),
    ))
}

/// An established RFCOMM multiplexer session (DLCI 0 already up) over an
/// [`L2capChannel`], plus at most one open data DLC at a time.
pub struct RfcommSession<'a, T> {
    l2cap: L2capChannel<'a, T>,
    initiator: bool,
    cfc_enabled: bool,
    dlci: Option<u8>,
    tx_credits: u8,
}

impl<'a, T: Read + Write> RfcommSession<'a, T> {
    /// Brings up the multiplexer control channel (DLCI 0): SABM/UA in
    /// the direction dictated by `initiator` (`true` if this device
    /// opened the underlying L2CAP channel, `false` if it accepted it —
    /// the two ends of a session must agree, since it fixes every
    /// subsequent frame's Address-byte C/R for the session's lifetime).
    pub fn open(
        mut l2cap: L2capChannel<'a, T>,
        initiator: bool,
    ) -> Result<Self, SerialDriverError> {
        if initiator {
            send_frame(
                &mut l2cap,
                &encode_u_frame(0, addr_cr(initiator, FRAME_SABM), FRAME_SABM, true),
            )?;
            await_u_frame(&mut l2cap, initiator, 0, FRAME_UA)?;
        } else {
            await_u_frame(&mut l2cap, initiator, 0, FRAME_SABM)?;
            send_frame(
                &mut l2cap,
                &encode_u_frame(0, addr_cr(initiator, FRAME_UA), FRAME_UA, true),
            )?;
        }
        Ok(Self {
            l2cap,
            initiator,
            cfc_enabled: false,
            dlci: None,
            tx_credits: 0,
        })
    }

    fn send_mcc(
        &mut self,
        cr: bool,
        cmd_type: u8,
        payload: &[u8],
    ) -> Result<(), SerialDriverError> {
        let mcc = encode_mcc(cr, cmd_type, payload);
        let frame = encode_uih_frame(0, addr_cr(self.initiator, FRAME_UIH), true, &mcc);
        send_frame(&mut self.l2cap, &frame)
    }

    fn await_mcc_response(&mut self, cmd_type: u8) -> Result<Vec<u8>, SerialDriverError> {
        for _ in 0..MAX_FRAME_ROUNDS {
            let frame = recv_frame(&mut self.l2cap)?;
            if frame.dlci != 0 || frame.frame_type != FRAME_UIH {
                continue;
            }
            let Some((got_type, cr, payload)) = decode_mcc(&frame.info) else {
                continue;
            };
            if got_type != cmd_type || cr {
                continue;
            }
            return Ok(payload.to_vec());
        }
        Err(SerialDriverError::Malformed(
            "too many RFCOMM frames waiting for an MCC response".into(),
        ))
    }

    fn await_pn_request(&mut self) -> Result<PnParams, SerialDriverError> {
        for _ in 0..MAX_FRAME_ROUNDS {
            let frame = recv_frame(&mut self.l2cap)?;
            if frame.dlci != 0 || frame.frame_type != FRAME_UIH {
                continue;
            }
            let Some((cmd_type, cr, payload)) = decode_mcc(&frame.info) else {
                continue;
            };
            if cmd_type != MCC_PN || !cr {
                continue;
            }
            let Some(pn) = decode_pn(payload) else {
                continue;
            };
            return Ok(pn);
        }
        Err(SerialDriverError::Malformed(
            "too many RFCOMM frames waiting for a PN request".into(),
        ))
    }

    fn request_pn(&mut self, dlci: u8) -> Result<PnParams, SerialDriverError> {
        let pn = PnParams {
            dlci,
            flow_ctrl: PN_FLOW_CTRL_CFC_REQUEST,
            priority: 0,
            ack_timer: 0,
            mtu: DEFAULT_FRAME_MTU,
            max_retrans: 0,
            credits: DEFAULT_CREDITS,
        };
        self.send_mcc(true, MCC_PN, &encode_pn(pn))?;
        let response = self.await_mcc_response(MCC_PN)?;
        decode_pn(&response)
            .ok_or_else(|| SerialDriverError::Malformed("malformed RFCOMM PN response".into()))
    }

    /// Sends our own MSC command and answers the peer's, in whichever
    /// order they arrive — the same bounded dual-wait shape as
    /// [`crate::l2cap::L2capChannel`]'s Configuration exchange.
    fn exchange_msc(&mut self, dlci: u8) -> Result<(), SerialDriverError> {
        self.send_mcc(true, MCC_MSC, &encode_msc(dlci, DEFAULT_V24_SIGNALS))?;

        let mut got_response = false;
        let mut answered_peer = false;
        for _ in 0..MAX_FRAME_ROUNDS {
            if got_response && answered_peer {
                return Ok(());
            }
            let frame = recv_frame(&mut self.l2cap)?;
            if frame.dlci != 0 || frame.frame_type != FRAME_UIH {
                continue;
            }
            let Some((cmd_type, cr, payload)) = decode_mcc(&frame.info) else {
                continue;
            };
            if cmd_type != MCC_MSC {
                continue;
            }
            if cr {
                let Some((peer_dlci, _signals)) = decode_msc(payload) else {
                    continue;
                };
                if peer_dlci != dlci {
                    continue;
                }
                let echo = payload.to_vec();
                self.send_mcc(false, MCC_MSC, &echo)?;
                answered_peer = true;
            } else {
                got_response = true;
            }
        }
        Err(SerialDriverError::Malformed(
            "too many RFCOMM frames exchanging MSC".into(),
        ))
    }

    /// Opens a data channel to `server_channel` (initiator role only —
    /// see the module doc's scope note): `PN` negotiation, then
    /// SABM/UA, then MSC.
    pub fn open_channel(&mut self, server_channel: u8) -> Result<(), SerialDriverError> {
        if !self.initiator {
            return Err(SerialDriverError::Malformed(
                "only the RFCOMM session initiator opens a data channel in this crate's scope"
                    .into(),
            ));
        }
        if !is_valid_server_channel(server_channel) {
            return Err(SerialDriverError::Malformed(format!(
                "RFCOMM server channel {server_channel} is out of the valid 1-30 range"
            )));
        }
        if self.dlci.is_some() {
            return Err(SerialDriverError::Malformed(
                "an RFCOMM data channel is already open on this session".into(),
            ));
        }
        let dlci = (server_channel << 1) | session_dir(self.initiator);

        let peer_pn = self.request_pn(dlci)?;
        self.cfc_enabled = peer_pn.flow_ctrl == PN_FLOW_CTRL_CFC_ACCEPT;
        self.tx_credits = if self.cfc_enabled { peer_pn.credits } else { 0 };

        send_frame(
            &mut self.l2cap,
            &encode_u_frame(dlci, addr_cr(self.initiator, FRAME_SABM), FRAME_SABM, true),
        )?;
        await_u_frame(&mut self.l2cap, self.initiator, dlci, FRAME_UA)?;

        self.exchange_msc(dlci)?;
        self.dlci = Some(dlci);
        Ok(())
    }

    /// Accepts an incoming data channel (acceptor role only): waits for
    /// `PN`, accepts it, waits for SABM, replies UA, then MSC. Returns
    /// the server channel number the peer requested.
    pub fn accept_channel(&mut self) -> Result<u8, SerialDriverError> {
        if self.initiator {
            return Err(SerialDriverError::Malformed(
                "only the RFCOMM session acceptor accepts a data channel in this crate's scope"
                    .into(),
            ));
        }
        if self.dlci.is_some() {
            return Err(SerialDriverError::Malformed(
                "an RFCOMM data channel is already open on this session".into(),
            ));
        }

        let peer_pn = self.await_pn_request()?;
        let dlci = peer_pn.dlci;
        let cfc_enabled = peer_pn.flow_ctrl == PN_FLOW_CTRL_CFC_REQUEST;
        self.cfc_enabled = cfc_enabled;
        self.tx_credits = if cfc_enabled { peer_pn.credits } else { 0 };

        let response = PnParams {
            dlci,
            flow_ctrl: if cfc_enabled {
                PN_FLOW_CTRL_CFC_ACCEPT
            } else {
                0
            },
            priority: peer_pn.priority,
            ack_timer: peer_pn.ack_timer,
            mtu: peer_pn.mtu.min(DEFAULT_FRAME_MTU),
            max_retrans: peer_pn.max_retrans,
            credits: DEFAULT_CREDITS,
        };
        self.send_mcc(false, MCC_PN, &encode_pn(response))?;

        await_u_frame(&mut self.l2cap, self.initiator, dlci, FRAME_SABM)?;
        send_frame(
            &mut self.l2cap,
            &encode_u_frame(dlci, addr_cr(self.initiator, FRAME_UA), FRAME_UA, true),
        )?;

        self.exchange_msc(dlci)?;
        self.dlci = Some(dlci);
        Ok(dlci >> 1)
    }

    /// The open data DLC's server channel number, if any.
    pub fn open_server_channel(&self) -> Option<u8> {
        self.dlci.map(|dlci| dlci >> 1)
    }

    /// Sends one UIH data frame on the open data channel. Always sends
    /// with P/F=0 and no credit byte, matching the kernel's own TX path
    /// (`rfcomm_process_tx`) — a credit grant is a wholly separate,
    /// zero-payload frame this crate doesn't send (see the module doc's
    /// scope note on steady-state credit replenishment).
    pub fn send(&mut self, payload: &[u8]) -> Result<(), SerialDriverError> {
        let dlci = self
            .dlci
            .ok_or_else(|| SerialDriverError::Malformed("no RFCOMM data channel is open".into()))?;
        if self.cfc_enabled {
            if self.tx_credits == 0 {
                return Err(SerialDriverError::CommandFailed(
                    "no RFCOMM credits available to send (no replenishment beyond the initial PN grant)".into(),
                ));
            }
            self.tx_credits -= 1;
        }
        let frame = encode_uih_frame(dlci, addr_cr(self.initiator, FRAME_UIH), false, payload);
        send_frame(&mut self.l2cap, &frame)
    }

    /// Waits for the next UIH data frame on the open data channel,
    /// skipping unrelated traffic. If the peer sends DISC for this
    /// channel while waiting, replies UA and returns an error — the
    /// channel is closed either way afterward.
    pub fn recv(&mut self) -> Result<Vec<u8>, SerialDriverError> {
        let dlci = self
            .dlci
            .ok_or_else(|| SerialDriverError::Malformed("no RFCOMM data channel is open".into()))?;
        for _ in 0..MAX_FRAME_ROUNDS {
            let frame = recv_frame(&mut self.l2cap)?;
            if frame.dlci != dlci {
                continue;
            }
            if frame.frame_type == FRAME_DISC {
                send_frame(
                    &mut self.l2cap,
                    &encode_u_frame(dlci, addr_cr(self.initiator, FRAME_UA), FRAME_UA, true),
                )?;
                self.dlci = None;
                return Err(SerialDriverError::CommandFailed(
                    "peer closed the RFCOMM data channel".into(),
                ));
            }
            if frame.frame_type != FRAME_UIH {
                continue;
            }
            let mut info = frame.info;
            if frame.pf {
                if info.is_empty() {
                    return Err(SerialDriverError::Malformed(
                        "credit-bearing RFCOMM frame missing its credit byte".into(),
                    ));
                }
                info.remove(0);
            }
            return Ok(info);
        }
        Err(SerialDriverError::Malformed(
            "too many unrelated RFCOMM frames while waiting for channel data".into(),
        ))
    }

    /// Closes the open data channel: DISC/UA on its DLCI.
    pub fn close_channel(&mut self) -> Result<(), SerialDriverError> {
        let dlci = self
            .dlci
            .ok_or_else(|| SerialDriverError::Malformed("no RFCOMM data channel is open".into()))?;
        send_frame(
            &mut self.l2cap,
            &encode_u_frame(dlci, addr_cr(self.initiator, FRAME_DISC), FRAME_DISC, true),
        )?;
        await_u_frame(&mut self.l2cap, self.initiator, dlci, FRAME_UA)?;
        self.dlci = None;
        Ok(())
    }

    /// Closes the multiplexer session: DISC/UA on DLCI 0. The data
    /// channel (if any) must already be closed via
    /// [`Self::close_channel`].
    pub fn close(mut self) -> Result<(), SerialDriverError> {
        if self.dlci.is_some() {
            return Err(SerialDriverError::Malformed(
                "close the RFCOMM data channel before closing the session".into(),
            ));
        }
        send_frame(
            &mut self.l2cap,
            &encode_u_frame(0, addr_cr(self.initiator, FRAME_DISC), FRAME_DISC, true),
        )?;
        await_u_frame(&mut self.l2cap, self.initiator, 0, FRAME_UA)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fcs_of_the_canonical_first_sabm_frame() {
        // Address=0x03 (DLCI 0, C/R=1), Control=0x3F (SABM|PF),
        // Length=0x01 (len8(0)) — the well-known first-frame-on-the-wire
        // bytes of any RFCOMM session, `03 3F 01 1C`.
        assert_eq!(fcs_byte(&[0x03, 0x3f, 0x01]), 0x1c);
        assert!(fcs_is_valid(&[0x03, 0x3f, 0x01], 0x1c));
        assert!(!fcs_is_valid(&[0x03, 0x3f, 0x01], 0x1d));
    }

    #[test]
    fn encode_address_matches_the_kernels_addr_macro() {
        assert_eq!(encode_address(0, true), 0x03);
        assert_eq!(encode_address(0, false), 0x01);
        assert_eq!(encode_address(5, true), 0x17);
        assert_eq!(decode_address(0x17), (5, true));
        assert_eq!(decode_address(0x03), (0, true));
    }

    #[test]
    fn encode_control_combines_frame_type_and_pf_bit() {
        assert_eq!(encode_control(FRAME_SABM, true), 0x3f);
        assert_eq!(encode_control(FRAME_SABM, false), 0x2f);
        assert_eq!(encode_control(FRAME_UIH, false), 0xef);
    }

    #[test]
    fn encode_length_uses_the_1_byte_form_at_and_under_127() {
        assert_eq!(encode_length(0), vec![0x01]);
        assert_eq!(encode_length(127), vec![0xff]);
        assert_eq!(decode_length(&[0xff]), Some((127, 1)));
    }

    #[test]
    fn encode_length_uses_the_2_byte_form_over_127() {
        let encoded = encode_length(200);
        assert_eq!(encoded.len(), 2);
        assert_eq!(decode_length(&encoded), Some((200, 2)));
    }

    #[test]
    fn u_frame_round_trips_through_decode() {
        let frame = encode_u_frame(3, true, FRAME_SABM, true);
        let decoded = decode_frame(&frame).unwrap();
        assert_eq!(decoded.dlci, 3);
        assert!(decoded.cr);
        assert_eq!(decoded.frame_type, FRAME_SABM);
        assert!(decoded.pf);
        assert!(decoded.info.is_empty());
    }

    #[test]
    fn uih_frame_round_trips_with_an_information_field() {
        let frame = encode_uih_frame(7, false, false, b"hello rfcomm");
        let decoded = decode_frame(&frame).unwrap();
        assert_eq!(decoded.dlci, 7);
        assert!(!decoded.cr);
        assert_eq!(decoded.frame_type, FRAME_UIH);
        assert_eq!(decoded.info, b"hello rfcomm");
    }

    #[test]
    fn uih_frame_round_trips_with_a_long_information_field_using_2_byte_length() {
        let payload = vec![0xABu8; 200];
        let frame = encode_uih_frame(1, true, true, &payload);
        let decoded = decode_frame(&frame).unwrap();
        assert_eq!(decoded.info, payload);
    }

    #[test]
    fn decode_frame_rejects_a_bad_fcs() {
        let mut frame = encode_u_frame(0, true, FRAME_SABM, true);
        *frame.last_mut().unwrap() ^= 0xFF;
        assert!(matches!(
            decode_frame(&frame),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn decode_frame_rejects_an_information_field_on_a_non_uih_frame() {
        // Hand-build a SABM-typed frame with a nonzero-length info field
        // (something a real peer should never send).
        let addr = encode_address(0, true);
        let ctrl = encode_control(FRAME_SABM, true);
        let len = encode_length(3);
        let mut frame = vec![addr, ctrl];
        frame.extend_from_slice(&len);
        frame.extend_from_slice(b"bad");
        frame.push(fcs_byte(&[addr, ctrl, *len.first().unwrap()]));
        assert!(matches!(
            decode_frame(&frame),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn mcc_round_trips_command_and_response() {
        let cmd = encode_mcc(true, MCC_PN, &[1, 2, 3]);
        let (cmd_type, cr, payload) = decode_mcc(&cmd).unwrap();
        assert_eq!(cmd_type, MCC_PN);
        assert!(cr);
        assert_eq!(payload, &[1, 2, 3]);

        let rsp = encode_mcc(false, MCC_MSC, &[9]);
        let (cmd_type, cr, payload) = decode_mcc(&rsp).unwrap();
        assert_eq!(cmd_type, MCC_MSC);
        assert!(!cr);
        assert_eq!(payload, &[9]);
    }

    #[test]
    fn pn_round_trips_all_fields() {
        let params = PnParams {
            dlci: 2,
            flow_ctrl: PN_FLOW_CTRL_CFC_REQUEST,
            priority: 7,
            ack_timer: 10,
            mtu: DEFAULT_FRAME_MTU,
            max_retrans: 3,
            credits: DEFAULT_CREDITS,
        };
        let encoded = encode_pn(params);
        assert_eq!(decode_pn(&encoded), Some(params));
    }

    #[test]
    fn msc_round_trips_dlci_and_signals() {
        let encoded = encode_msc(5, DEFAULT_V24_SIGNALS);
        let (dlci, signals) = decode_msc(&encoded).unwrap();
        assert_eq!(dlci, 5);
        assert_eq!(signals, DEFAULT_V24_SIGNALS | 0x01);
    }

    #[test]
    fn is_valid_server_channel_accepts_only_1_through_30() {
        assert!(!is_valid_server_channel(0));
        assert!(is_valid_server_channel(1));
        assert!(is_valid_server_channel(30));
        assert!(!is_valid_server_channel(31));
    }

    // --- Session-level integration tests, over a full HCI ACL + L2CAP +
    // RFCOMM stack against a MockTransport. ---

    use crate::hci::HciController;
    use crate::l2cap::{self, L2capChannel};
    use crate::serial_transport::mock::MockTransport;

    const ACL_HANDLE: u16 = 0x0042;
    const REMOTE_L2CAP_CID: u16 = 0x0050;
    const LOCAL_L2CAP_CID: u16 = 0x0040; // matches l2cap's fixed CID_DYN_START
    const L2CAP_CID_SIGNALING: u16 = 0x0001;

    const L2CAP_CODE_CONNECTION_RESPONSE: u8 = 0x03;
    const L2CAP_CODE_CONFIGURATION_REQUEST: u8 = 0x04;
    const L2CAP_CODE_CONFIGURATION_RESPONSE: u8 = 0x05;

    fn acl_packet(handle: u16, payload: &[u8]) -> Vec<u8> {
        const PACKET_ACL_DATA: u8 = 0x02;
        const ACL_PB_START: u8 = 0x02;
        let mut pkt = vec![PACKET_ACL_DATA];
        pkt.extend_from_slice(&((handle & 0x0FFF) | (u16::from(ACL_PB_START) << 12)).to_le_bytes());
        pkt.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        pkt.extend_from_slice(payload);
        pkt
    }

    fn l2cap_pdu(cid: u16, payload: &[u8]) -> Vec<u8> {
        let mut pdu = (payload.len() as u16).to_le_bytes().to_vec();
        pdu.extend_from_slice(&cid.to_le_bytes());
        pdu.extend_from_slice(payload);
        pdu
    }

    fn signaling_command(code: u8, ident: u8, data: &[u8]) -> Vec<u8> {
        let mut cmd = vec![code, ident];
        cmd.extend_from_slice(&(data.len() as u16).to_le_bytes());
        cmd.extend_from_slice(data);
        cmd
    }

    fn signaling_frame(code: u8, ident: u8, data: &[u8]) -> Vec<u8> {
        acl_packet(
            ACL_HANDLE,
            &l2cap_pdu(L2CAP_CID_SIGNALING, &signaling_command(code, ident, data)),
        )
    }

    fn data_frame(payload: &[u8]) -> Vec<u8> {
        acl_packet(ACL_HANDLE, &l2cap_pdu(LOCAL_L2CAP_CID, payload))
    }

    /// Connection Response (success), Configuration Response (success),
    /// and Configuration Request (from the peer): enough for
    /// [`L2capChannel::connect`] to complete.
    fn l2cap_handshake_bytes() -> Vec<u8> {
        let mut conn_rsp = Vec::new();
        conn_rsp.extend_from_slice(&REMOTE_L2CAP_CID.to_le_bytes());
        conn_rsp.extend_from_slice(&LOCAL_L2CAP_CID.to_le_bytes());
        conn_rsp.extend_from_slice(&0u16.to_le_bytes()); // result: success
        conn_rsp.extend_from_slice(&0u16.to_le_bytes()); // status

        let mut conf_rsp = Vec::new();
        conf_rsp.extend_from_slice(&REMOTE_L2CAP_CID.to_le_bytes());
        conf_rsp.extend_from_slice(&0u16.to_le_bytes()); // flags
        conf_rsp.extend_from_slice(&0u16.to_le_bytes()); // result: success

        let mut conf_req = Vec::new();
        conf_req.extend_from_slice(&LOCAL_L2CAP_CID.to_le_bytes());
        conf_req.extend_from_slice(&0u16.to_le_bytes()); // flags

        let mut bytes = signaling_frame(L2CAP_CODE_CONNECTION_RESPONSE, 1, &conn_rsp);
        bytes.extend_from_slice(&signaling_frame(
            L2CAP_CODE_CONFIGURATION_RESPONSE,
            2,
            &conf_rsp,
        ));
        bytes.extend_from_slice(&signaling_frame(
            L2CAP_CODE_CONFIGURATION_REQUEST,
            9,
            &conf_req,
        ));
        bytes
    }

    fn peer_u_frame(peer_initiator: bool, dlci: u8, frame_type: u8) -> Vec<u8> {
        encode_u_frame(dlci, addr_cr(peer_initiator, frame_type), frame_type, true)
    }

    fn peer_mcc_frame(peer_initiator: bool, cr: bool, cmd_type: u8, payload: &[u8]) -> Vec<u8> {
        let mcc = encode_mcc(cr, cmd_type, payload);
        encode_uih_frame(0, addr_cr(peer_initiator, FRAME_UIH), true, &mcc)
    }

    fn peer_data_frame(peer_initiator: bool, dlci: u8, payload: &[u8]) -> Vec<u8> {
        encode_uih_frame(dlci, addr_cr(peer_initiator, FRAME_UIH), false, payload)
    }

    #[test]
    fn client_session_full_lifecycle_round_trips_data() {
        const SERVER_CHANNEL: u8 = 1;
        const DLCI: u8 = SERVER_CHANNEL << 1; // session_dir(true) == 0

        let mut inbound = l2cap_handshake_bytes();
        inbound.extend_from_slice(&data_frame(&peer_u_frame(false, 0, FRAME_UA)));
        let peer_pn_response = PnParams {
            dlci: DLCI,
            flow_ctrl: 0,
            priority: 0,
            ack_timer: 0,
            mtu: DEFAULT_FRAME_MTU,
            max_retrans: 0,
            credits: 0,
        };
        inbound.extend_from_slice(&data_frame(&peer_mcc_frame(
            false,
            false,
            MCC_PN,
            &encode_pn(peer_pn_response),
        )));
        inbound.extend_from_slice(&data_frame(&peer_u_frame(false, DLCI, FRAME_UA)));
        inbound.extend_from_slice(&data_frame(&peer_mcc_frame(false, false, MCC_MSC, &[])));
        inbound.extend_from_slice(&data_frame(&peer_mcc_frame(
            false,
            true,
            MCC_MSC,
            &encode_msc(DLCI, DEFAULT_V24_SIGNALS),
        )));
        inbound.extend_from_slice(&data_frame(&peer_data_frame(false, DLCI, b"hello rfcomm")));
        inbound.extend_from_slice(&data_frame(&peer_u_frame(false, DLCI, FRAME_UA)));
        inbound.extend_from_slice(&data_frame(&peer_u_frame(false, 0, FRAME_UA)));

        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let l2cap = L2capChannel::connect(&mut hci, ACL_HANDLE, l2cap::PSM_RFCOMM).unwrap();
        let mut session = RfcommSession::open(l2cap, true).unwrap();

        session.open_channel(SERVER_CHANNEL).unwrap();
        assert_eq!(session.open_server_channel(), Some(SERVER_CHANNEL));
        assert_eq!(session.recv().unwrap(), b"hello rfcomm");
        session.close_channel().unwrap();
        assert_eq!(session.open_server_channel(), None);
        session.close().unwrap();
    }

    const L2CAP_CODE_CONNECTION_REQUEST: u8 = 0x02;

    /// Connection Request (from the peer), Configuration Response, and
    /// Configuration Request: enough for [`L2capChannel::accept`] to
    /// complete.
    fn l2cap_accept_handshake_bytes() -> Vec<u8> {
        let mut conn_req = Vec::new();
        conn_req.extend_from_slice(&l2cap::PSM_RFCOMM.to_le_bytes());
        conn_req.extend_from_slice(&REMOTE_L2CAP_CID.to_le_bytes());

        let mut conf_rsp = Vec::new();
        conf_rsp.extend_from_slice(&REMOTE_L2CAP_CID.to_le_bytes());
        conf_rsp.extend_from_slice(&0u16.to_le_bytes());
        conf_rsp.extend_from_slice(&0u16.to_le_bytes());

        let mut conf_req = Vec::new();
        conf_req.extend_from_slice(&LOCAL_L2CAP_CID.to_le_bytes());
        conf_req.extend_from_slice(&0u16.to_le_bytes());

        let mut bytes = signaling_frame(L2CAP_CODE_CONNECTION_REQUEST, 5, &conn_req);
        bytes.extend_from_slice(&signaling_frame(
            L2CAP_CODE_CONFIGURATION_RESPONSE,
            1,
            &conf_rsp,
        ));
        bytes.extend_from_slice(&signaling_frame(
            L2CAP_CODE_CONFIGURATION_REQUEST,
            9,
            &conf_req,
        ));
        bytes
    }

    #[test]
    fn server_session_accepts_channel_and_exchanges_data() {
        const SERVER_CHANNEL: u8 = 3;
        const DLCI: u8 = SERVER_CHANNEL << 1; // the peer (initiator) chose dir=0

        let mut inbound = l2cap_accept_handshake_bytes();
        inbound.extend_from_slice(&data_frame(&peer_u_frame(true, 0, FRAME_SABM)));
        let peer_pn_request = PnParams {
            dlci: DLCI,
            flow_ctrl: 0,
            priority: 0,
            ack_timer: 0,
            mtu: DEFAULT_FRAME_MTU,
            max_retrans: 0,
            credits: 0,
        };
        inbound.extend_from_slice(&data_frame(&peer_mcc_frame(
            true,
            true,
            MCC_PN,
            &encode_pn(peer_pn_request),
        )));
        inbound.extend_from_slice(&data_frame(&peer_u_frame(true, DLCI, FRAME_SABM)));
        inbound.extend_from_slice(&data_frame(&peer_mcc_frame(true, false, MCC_MSC, &[])));
        inbound.extend_from_slice(&data_frame(&peer_mcc_frame(
            true,
            true,
            MCC_MSC,
            &encode_msc(DLCI, DEFAULT_V24_SIGNALS),
        )));
        inbound.extend_from_slice(&data_frame(&peer_data_frame(true, DLCI, b"ping")));
        inbound.extend_from_slice(&data_frame(&peer_u_frame(true, DLCI, FRAME_UA)));

        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let l2cap = L2capChannel::accept(&mut hci, ACL_HANDLE, l2cap::PSM_RFCOMM).unwrap();
        let mut session = RfcommSession::open(l2cap, false).unwrap();

        let accepted_channel = session.accept_channel().unwrap();
        assert_eq!(accepted_channel, SERVER_CHANNEL);
        assert_eq!(session.recv().unwrap(), b"ping");
        session.send(b"pong").unwrap();
        session.close_channel().unwrap();
    }

    #[test]
    fn open_channel_rejects_an_out_of_range_server_channel() {
        let mut inbound = l2cap_handshake_bytes();
        inbound.extend_from_slice(&data_frame(&peer_u_frame(false, 0, FRAME_UA)));

        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let l2cap = L2capChannel::connect(&mut hci, ACL_HANDLE, l2cap::PSM_RFCOMM).unwrap();
        let mut session = RfcommSession::open(l2cap, true).unwrap();
        assert!(matches!(
            session.open_channel(0),
            Err(SerialDriverError::Malformed(_))
        ));
        assert!(matches!(
            session.open_channel(31),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn open_channel_is_rejected_on_the_acceptor_side() {
        let mut inbound = l2cap_accept_handshake_bytes();
        inbound.extend_from_slice(&data_frame(&peer_u_frame(true, 0, FRAME_SABM)));

        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let l2cap = L2capChannel::accept(&mut hci, ACL_HANDLE, l2cap::PSM_RFCOMM).unwrap();
        let mut session = RfcommSession::open(l2cap, false).unwrap();
        assert!(matches!(
            session.open_channel(1),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn send_stops_once_cfc_credits_from_the_initial_pn_grant_are_exhausted() {
        const SERVER_CHANNEL: u8 = 1;
        const DLCI: u8 = SERVER_CHANNEL << 1;

        let mut inbound = l2cap_handshake_bytes();
        inbound.extend_from_slice(&data_frame(&peer_u_frame(false, 0, FRAME_UA)));
        let peer_pn_response = PnParams {
            dlci: DLCI,
            flow_ctrl: PN_FLOW_CTRL_CFC_ACCEPT,
            priority: 0,
            ack_timer: 0,
            mtu: DEFAULT_FRAME_MTU,
            max_retrans: 0,
            credits: 2,
        };
        inbound.extend_from_slice(&data_frame(&peer_mcc_frame(
            false,
            false,
            MCC_PN,
            &encode_pn(peer_pn_response),
        )));
        inbound.extend_from_slice(&data_frame(&peer_u_frame(false, DLCI, FRAME_UA)));
        inbound.extend_from_slice(&data_frame(&peer_mcc_frame(false, false, MCC_MSC, &[])));
        inbound.extend_from_slice(&data_frame(&peer_mcc_frame(
            false,
            true,
            MCC_MSC,
            &encode_msc(DLCI, DEFAULT_V24_SIGNALS),
        )));

        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let l2cap = L2capChannel::connect(&mut hci, ACL_HANDLE, l2cap::PSM_RFCOMM).unwrap();
        let mut session = RfcommSession::open(l2cap, true).unwrap();
        session.open_channel(SERVER_CHANNEL).unwrap();

        session.send(b"one").unwrap();
        session.send(b"two").unwrap();
        assert!(matches!(
            session.send(b"three"),
            Err(SerialDriverError::CommandFailed(_))
        ));
    }

    #[test]
    fn send_without_an_open_channel_is_an_error() {
        let mut inbound = l2cap_handshake_bytes();
        inbound.extend_from_slice(&data_frame(&peer_u_frame(false, 0, FRAME_UA)));

        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let l2cap = L2capChannel::connect(&mut hci, ACL_HANDLE, l2cap::PSM_RFCOMM).unwrap();
        let mut session = RfcommSession::open(l2cap, true).unwrap();
        assert!(matches!(
            session.send(b"data"),
            Err(SerialDriverError::Malformed(_))
        ));
    }
}
