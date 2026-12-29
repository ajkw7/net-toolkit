//! RFCOMM (ETSI TS 07.10 / GSM 07.10, profiled by Bluetooth Core Spec
//! Part F) over an established [`crate::l2cap::L2capChannel`] (via
//! [`crate::l2cap::L2capMux`]): the multiplexer control channel (DLCI
//! 0), any number of concurrently open data DLCs, the `PN`/`MSC` MCC
//! commands needed to open one and exchange modem-status signals,
//! `TEST`/`RPN`/`RLS`/`FCON`/`FCOFF`, and steady-state credit
//! replenishment past the initial `PN` grant.
//!
//! Verified against the Linux kernel's own Bluetooth stack —
//! `include/net/bluetooth/rfcomm.h` for every struct/constant referenced
//! below (`RFCOMM_SABM`/`_UA`/`_DM`/`_DISC`/`_UIH`, `RFCOMM_PN`/`_MSC`/
//! `_TEST`/`_RPN`/`_RLS`/`_FCON`/`_FCOFF`, `struct rfcomm_pn`/`_msc`/
//! `_rpn`/`_rls`, the `RFCOMM_V24_*`/`RFCOMM_RPN_*` bits,
//! `RFCOMM_MAX_CREDITS`), and `net/bluetooth/rfcomm/core.c` for the
//! wire-level encoding this header alone doesn't pin down: the
//! Address/Control/MCC-type bit packing macros (`__addr`, `__ctrl`,
//! `__mcc_type`, `__len8`/`__len16`, `__rpn_line_settings`), the FCS-8
//! table and its per-frame-type coverage (`__fcs`/`__fcs2`), the
//! credit-based flow control byte values (`0xf0`/`0xe0`) and the
//! dedicated credit-grant frame's exact shape (`rfcomm_send_credits`),
//! `rfcomm_process_tx`'s replenishment low-water mark and ceiling, and
//! `rfcomm_recv_rpn`'s field-by-field negotiation. RLS's `status` byte is
//! kept opaque rather than decoded into named bits — neither
//! `rfcomm.h`/`rfcomm/core.c` nor BlueZ's `monitor/rfcomm.c` name
//! individual error bits.

use std::collections::HashMap;
use std::io::{Read, Write};

use crate::error::SerialDriverError;
use crate::l2cap::{L2capChannel, L2capMux};

const FRAME_SABM: u8 = 0x2f;
const FRAME_DISC: u8 = 0x43;
const FRAME_UA: u8 = 0x63;
const FRAME_DM: u8 = 0x0f;
const FRAME_UIH: u8 = 0xef;

/// Poll/Final bit (Control field, bit 4).
const PF_BIT: u8 = 0x10;

const MCC_TEST: u8 = 0x08;
const MCC_RLS: u8 = 0x14;
const MCC_FCOFF: u8 = 0x18;
const MCC_PN: u8 = 0x20;
const MCC_RPN: u8 = 0x24;
const MCC_FCON: u8 = 0x28;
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

/// `RFCOMM_MAX_CREDITS` (rfcomm.h) — the ceiling this crate replenishes
/// up to once CFC is enabled, distinct from [`DEFAULT_CREDITS`] (the
/// initial `PN`-negotiated grant); matches `rfcomm_process_tx`
/// (rfcomm/core.c), where `d->cfc` is fixed at this value once CFC is
/// confirmed enabled.
const RFCOMM_MAX_CREDITS: u8 = 40;

/// `d->cfc >> 2` in `rfcomm_process_tx` — the rx-credit low-water mark
/// that triggers sending more.
const CREDIT_REPLENISH_THRESHOLD: u8 = RFCOMM_MAX_CREDITS >> 2;

/// RPN defaults (rfcomm.h): the only line settings this crate (like the
/// kernel's own `rfcomm_recv_rpn`) ever reports or accepts, since neither
/// drives a real UART.
const RFCOMM_RPN_BR_9600: u8 = 0x3;
const RFCOMM_RPN_DATA_8: u8 = 0x3;
const RFCOMM_RPN_STOP_1: u8 = 0;
const RFCOMM_RPN_PARITY_NONE: u8 = 0x0;
const RFCOMM_RPN_FLOW_NONE: u8 = 0x00;
const RFCOMM_RPN_XON_CHAR: u8 = 0x11;
const RFCOMM_RPN_XOFF_CHAR: u8 = 0x13;

const RFCOMM_RPN_PM_BITRATE: u16 = 0x0001;
const RFCOMM_RPN_PM_DATA: u16 = 0x0002;
const RFCOMM_RPN_PM_STOP: u16 = 0x0004;
const RFCOMM_RPN_PM_PARITY: u16 = 0x0008;
const RFCOMM_RPN_PM_PARITY_TYPE: u16 = 0x0010;
const RFCOMM_RPN_PM_XON: u16 = 0x0020;
const RFCOMM_RPN_PM_XOFF: u16 = 0x0040;
const RFCOMM_RPN_PM_FLOW: u16 = 0x3F00;
/// `RFCOMM_RPN_PM_ALL` — every field valid; what a 1-byte RPN query
/// response reports (rfcomm/core.c's `rpn_out` path).
const RFCOMM_RPN_PM_ALL: u16 = 0x3F7F;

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

const MAX_FRAME_LEN: usize = 32767;

/// EA-terminated length (rfcomm/core.c `__len8`/`__len16`): 1 byte
/// (`(len << 1) | 1`) for `len <= 127`, else 2 bytes little-endian
/// (`len << 1`, EA bit clear on the first byte).
fn encode_length(len: usize) -> Result<Vec<u8>, SerialDriverError> {
    if len <= 127 {
        Ok(vec![((len as u8) << 1) | 1])
    } else if len <= MAX_FRAME_LEN {
        Ok(((len as u16) << 1).to_le_bytes().to_vec())
    } else {
        Err(SerialDriverError::Malformed(format!(
            "RFCOMM frame length {len} exceeds maximum {MAX_FRAME_LEN}"
        )))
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
fn encode_uih_frame(
    dlci: u8,
    cr: bool,
    pf: bool,
    info: &[u8],
) -> Result<Vec<u8>, SerialDriverError> {
    let addr = encode_address(dlci, cr);
    let ctrl = encode_control(FRAME_UIH, pf);
    let len_bytes = encode_length(info.len())?;
    let fcs = fcs_byte(&[addr, ctrl]);

    let mut frame = Vec::with_capacity(2 + len_bytes.len() + info.len() + 1);
    frame.push(addr);
    frame.push(ctrl);
    frame.extend_from_slice(&len_bytes);
    frame.extend_from_slice(info);
    frame.push(fcs);
    Ok(frame)
}

struct DecodedFrame {
    dlci: u8,
    cr: bool,
    frame_type: u8,
    pf: bool,
    info: Vec<u8>,
    /// A trailing credit octet (credit-based flow control): present on
    /// any UIH frame with `PF=1`, sitting *outside* the Length-declared
    /// `info` region, right before the FCS — `rfcomm_send_credits`
    /// (rfcomm/core.c) always declares `Length=0` even though one more
    /// byte (the credit count) still follows.
    credit: Option<u8>,
}

fn decode_frame(bytes: &[u8], cfc_enabled: bool) -> Result<DecodedFrame, SerialDriverError> {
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

    let credit_bearing = frame_type == FRAME_UIH && pf && dlci != 0 && cfc_enabled;
    let credit_pos = 2 + len_size;
    let credit = credit_bearing
        .then(|| bytes.get(credit_pos).copied().ok_or_else(too_short))
        .transpose()?;
    let info_start = credit_pos + usize::from(credit_bearing);
    let info = bytes
        .get(info_start..info_start + info_len)
        .ok_or_else(too_short)?;
    let fcs_pos = info_start + info_len;
    let received_fcs = *bytes.get(fcs_pos).ok_or_else(too_short)?;

    let fcs_span_end = if frame_type == FRAME_UIH {
        2
    } else {
        credit_pos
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
        credit,
    })
}

/// A dedicated credit grant (rfcomm/core.c `rfcomm_send_credits`): a
/// data-free UIH frame with `PF=1` and `Length=0`, plus one trailing
/// credit-count byte before the FCS — see [`DecodedFrame::credit`].
fn encode_credit_frame(dlci: u8, cr: bool, credits: u8) -> Vec<u8> {
    let addr = encode_address(dlci, cr);
    let ctrl = encode_control(FRAME_UIH, true);
    let len = 0x01u8; // __len8(0)
    let fcs = fcs_byte(&[addr, ctrl]);
    vec![addr, ctrl, len, credits, fcs]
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

fn encode_mcc(cr: bool, cmd_type: u8, payload: &[u8]) -> Result<Vec<u8>, SerialDriverError> {
    let mut mcc = vec![encode_mcc_type(cr, cmd_type)];
    mcc.extend_from_slice(&encode_length(payload.len())?);
    mcc.extend_from_slice(payload);
    Ok(mcc)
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

/// `struct rfcomm_rls` (rfcomm.h): the `dlci` field is address-byte-shaped
/// like [`encode_msc`]'s. `status` is an opaque byte — neither
/// `rfcomm.h`/`rfcomm/core.c` nor BlueZ's `monitor/rfcomm.c` (whose
/// `GET_ERROR` macro just masks `& 0x0f`) name individual error bits, so
/// this crate reports/echoes it verbatim rather than inventing names for
/// bits it can't verify.
fn encode_rls(dlci: u8, status: u8) -> [u8; 2] {
    [encode_address(dlci, true), status]
}

fn decode_rls(bytes: &[u8]) -> Option<(u8, u8)> {
    let &[addr_byte, status] = bytes.get(0..2)? else {
        return None;
    };
    Some((decode_address(addr_byte).0, status))
}

/// RFCOMM line settings (`RPN`, `struct rfcomm_rpn` in rfcomm.h): 8 bytes
/// — `dlci`, `bit_rate`, a packed `line_settings` byte
/// (`__rpn_line_settings`: `data_bits` bits0-1, `stop_bits` bit2,
/// `parity` bits3-5), `flow_ctrl`, `xon_char`, `xoff_char`, then a
/// little-endian `param_mask`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RpnSettings {
    /// `RFCOMM_RPN_BR_*` (rfcomm.h): a baud-rate code, not a raw bps value.
    pub bit_rate: u8,
    /// `RFCOMM_RPN_DATA_*`: data bits per character.
    pub data_bits: u8,
    /// `RFCOMM_RPN_STOP_*`: stop bits.
    pub stop_bits: u8,
    /// `RFCOMM_RPN_PARITY_*`.
    pub parity: u8,
    /// `RFCOMM_RPN_FLOW_*`.
    pub flow_ctrl: u8,
    /// The XON flow-control character.
    pub xon_char: u8,
    /// The XOFF flow-control character.
    pub xoff_char: u8,
    /// `RFCOMM_RPN_PM_*` bits: which fields above are meaningful.
    pub param_mask: u16,
}

fn encode_rpn(dlci: u8, s: RpnSettings) -> [u8; 8] {
    let line_settings = (s.data_bits & 0x3) | ((s.stop_bits & 0x1) << 2) | ((s.parity & 0x7) << 3);
    let mask = s.param_mask.to_le_bytes();
    [
        encode_address(dlci, true),
        s.bit_rate,
        line_settings,
        s.flow_ctrl,
        s.xon_char,
        s.xoff_char,
        mask[0],
        mask[1],
    ]
}

fn decode_rpn_full(bytes: &[u8]) -> Option<(u8, RpnSettings)> {
    let &[
        addr,
        bit_rate,
        line_settings,
        flow_ctrl,
        xon_char,
        xoff_char,
        m0,
        m1,
    ] = bytes.get(0..8)?
    else {
        return None;
    };
    Some((
        decode_address(addr).0,
        RpnSettings {
            bit_rate,
            data_bits: line_settings & 0x3,
            stop_bits: (line_settings >> 2) & 0x1,
            parity: (line_settings >> 3) & 0x7,
            flow_ctrl,
            xon_char,
            xoff_char,
            param_mask: u16::from_le_bytes([m0, m1]),
        },
    ))
}

/// The only line settings this crate (like the kernel's own
/// `rfcomm_recv_rpn`) ever reports or accepts — neither drives a real
/// UART, the same honesty stance as `NullSensor`/`Null*` radios elsewhere
/// in the workspace.
fn rpn_defaults() -> RpnSettings {
    RpnSettings {
        bit_rate: RFCOMM_RPN_BR_9600,
        data_bits: RFCOMM_RPN_DATA_8,
        stop_bits: RFCOMM_RPN_STOP_1,
        parity: RFCOMM_RPN_PARITY_NONE,
        flow_ctrl: RFCOMM_RPN_FLOW_NONE,
        xon_char: RFCOMM_RPN_XON_CHAR,
        xoff_char: RFCOMM_RPN_XOFF_CHAR,
        param_mask: RFCOMM_RPN_PM_ALL,
    }
}

/// One field of `rfcomm_recv_rpn`'s negotiation rule, applied identically
/// to every RPN field: unset in `requested_mask`, stays `0` (matching the
/// kernel, which only initializes fields it's asked about); set and
/// already `default`, accepted as-is; set but different, corrected to
/// `default` with its bit cleared in `*out_mask`.
fn negotiate_rpn_field(
    out_mask: &mut u16,
    mask_bit: u16,
    requested_mask: u16,
    requested: u8,
    default: u8,
) -> u8 {
    if requested_mask & mask_bit == 0 {
        return 0;
    }
    if requested == default {
        requested
    } else {
        *out_mask ^= mask_bit;
        default
    }
}

fn negotiate_rpn(requested: RpnSettings) -> RpnSettings {
    let d = rpn_defaults();
    let mut param_mask = RFCOMM_RPN_PM_ALL;
    let field = |out_mask: &mut u16, mask_bit, requested_field, default| {
        negotiate_rpn_field(
            out_mask,
            mask_bit,
            requested.param_mask,
            requested_field,
            default,
        )
    };

    let bit_rate = field(
        &mut param_mask,
        RFCOMM_RPN_PM_BITRATE,
        requested.bit_rate,
        d.bit_rate,
    );
    let data_bits = field(
        &mut param_mask,
        RFCOMM_RPN_PM_DATA,
        requested.data_bits,
        d.data_bits,
    );
    let stop_bits = field(
        &mut param_mask,
        RFCOMM_RPN_PM_STOP,
        requested.stop_bits,
        d.stop_bits,
    );
    let parity = field(
        &mut param_mask,
        RFCOMM_RPN_PM_PARITY,
        requested.parity,
        d.parity,
    );
    if requested.param_mask & RFCOMM_RPN_PM_PARITY_TYPE != 0 && requested.parity != d.parity {
        param_mask &= !RFCOMM_RPN_PM_PARITY_TYPE;
    }
    let flow_ctrl = field(
        &mut param_mask,
        RFCOMM_RPN_PM_FLOW,
        requested.flow_ctrl,
        d.flow_ctrl,
    );
    let xon_char = field(
        &mut param_mask,
        RFCOMM_RPN_PM_XON,
        requested.xon_char,
        d.xon_char,
    );
    let xoff_char = field(
        &mut param_mask,
        RFCOMM_RPN_PM_XOFF,
        requested.xoff_char,
        d.xoff_char,
    );

    RpnSettings {
        bit_rate,
        data_bits,
        stop_bits,
        parity,
        flow_ctrl,
        xon_char,
        xoff_char,
        param_mask,
    }
}

/// Builds an `RPN` response for `payload` — either form of an incoming
/// `RPN` command: a 1-byte query (just the address byte), answered with
/// [`rpn_defaults`], or a full 8-byte settings request, answered via
/// [`negotiate_rpn`] (`rfcomm_recv_rpn`'s own `len == 1` branch).
fn build_rpn_response(payload: &[u8]) -> Option<(u8, RpnSettings)> {
    if payload.len() == 1 {
        let &dlci = payload.first()?;
        return Some((decode_address(dlci).0, rpn_defaults()));
    }
    let (dlci, requested) = decode_rpn_full(payload)?;
    Some((dlci, negotiate_rpn(requested)))
}

/// The response payload for an unsolicited peer-initiated MCC command
/// this crate always answers automatically (GSM 07.10 expects a prompt
/// response to `TEST`/`FCON`/`FCOFF`/`RLS`/`RPN`) — `None` for anything
/// else (a response to something *we* sent, or an MCC type this crate
/// doesn't auto-handle).
fn build_mcc_auto_response(cmd_type: u8, payload: &[u8]) -> Option<Vec<u8>> {
    match cmd_type {
        MCC_TEST => Some(payload.to_vec()),
        MCC_FCON | MCC_FCOFF => Some(Vec::new()),
        MCC_RLS => {
            let (dlci, status) = decode_rls(payload)?;
            Some(encode_rls(dlci, status).to_vec())
        }
        MCC_RPN => {
            let (dlci, settings) = build_rpn_response(payload)?;
            Some(encode_rpn(dlci, settings).to_vec())
        }
        _ => None,
    }
}

fn send_frame<T: Read + Write>(
    mux: &mut L2capMux<'_, T>,
    channel: &L2capChannel,
    frame: &[u8],
) -> Result<(), SerialDriverError> {
    mux.send(channel, frame)
}

fn recv_frame<T: Read + Write>(
    mux: &mut L2capMux<'_, T>,
    channel: &L2capChannel,
    dlcs: &HashMap<u8, DlcState>,
) -> Result<DecodedFrame, SerialDriverError> {
    let payload = mux.recv(channel)?;
    let cfc_enabled = payload.first().is_some_and(|&addr| {
        dlcs.get(&decode_address(addr).0)
            .is_some_and(|d| d.cfc_enabled)
    });
    decode_frame(&payload, cfc_enabled)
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

/// A data DLC's DLCI, given the server channel it was opened on.
/// `__session_dir(s) = s->initiator ? 0x00 : 0x01` (rfcomm/core.c) — the
/// direction bit folded into a DLCI (`__dlci(dir, chn)`) by whichever
/// side actually originates that channel. This crate only supports the
/// session initiator originating a data channel, so that bit is always
/// `0`, fixed by *who originated the channel* — not by which side
/// (initiator or acceptor) happens to be calling `send`/`recv`/
/// `close_channel`/`is_channel_open` right now; the acceptor never
/// independently recomputes it either, it just echoes back whatever
/// DLCI arrived in the initiator's SABM.
fn dlci_for_server_channel(server_channel: u8) -> u8 {
    server_channel << 1
}

fn await_u_frame<T: Read + Write>(
    mux: &mut L2capMux<'_, T>,
    channel: &L2capChannel,
    initiator: bool,
    expected_dlci: u8,
    expected_type: u8,
) -> Result<(), SerialDriverError> {
    for _ in 0..MAX_FRAME_ROUNDS {
        let frame = recv_frame(mux, channel, &HashMap::new())?;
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

const MAX_DLC_INBOX: usize = 64;

/// Per-DLC negotiated state: whether credit-based flow control is on for
/// this DLC, and (only meaningful when it is) the outgoing/incoming
/// credit balances — see [`RfcommSession::send`]/[`RfcommSession::recv`].
struct DlcState {
    cfc_enabled: bool,
    tx_credits: u8,
    rx_credits: u8,
    mtu: u16,
    inbox: std::collections::VecDeque<Vec<u8>>,
}

/// An established RFCOMM multiplexer session (DLCI 0 already up) over an
/// [`L2capChannel`], with any number of concurrently open data DLCs.
pub struct RfcommSession<'a, T> {
    mux: L2capMux<'a, T>,
    channel: L2capChannel,
    initiator: bool,
    dlcs: HashMap<u8, DlcState>,
}

impl<'a, T: Read + Write> RfcommSession<'a, T> {
    /// Brings up the multiplexer control channel (DLCI 0) on `channel`
    /// (an already-connected L2CAP channel from `mux`): SABM/UA in the
    /// direction dictated by `initiator` (`true` if this device opened
    /// the underlying L2CAP channel, `false` if it accepted it — the two
    /// ends of a session must agree, since it fixes every subsequent
    /// frame's Address-byte C/R for the session's lifetime).
    pub fn open(
        mut mux: L2capMux<'a, T>,
        channel: L2capChannel,
        initiator: bool,
    ) -> Result<Self, SerialDriverError> {
        if initiator {
            send_frame(
                &mut mux,
                &channel,
                &encode_u_frame(0, addr_cr(initiator, FRAME_SABM), FRAME_SABM, true),
            )?;
            await_u_frame(&mut mux, &channel, initiator, 0, FRAME_UA)?;
        } else {
            await_u_frame(&mut mux, &channel, initiator, 0, FRAME_SABM)?;
            send_frame(
                &mut mux,
                &channel,
                &encode_u_frame(0, addr_cr(initiator, FRAME_UA), FRAME_UA, true),
            )?;
        }
        Ok(Self {
            mux,
            channel,
            initiator,
            dlcs: HashMap::new(),
        })
    }

    fn send_mcc(
        &mut self,
        cr: bool,
        cmd_type: u8,
        payload: &[u8],
    ) -> Result<(), SerialDriverError> {
        let mcc = encode_mcc(cr, cmd_type, payload)?;
        // `PF=0`: credit-based flow control's credit octet is the only
        // meaning `PF=1` ever carries on a UIH frame in this profile
        // (rfcomm/core.c never sets it on an MCC send), and MCC exchange
        // (DLCI 0) doesn't use CFC at all.
        let frame = encode_uih_frame(0, addr_cr(self.initiator, FRAME_UIH), false, &mcc)?;
        send_frame(&mut self.mux, &self.channel, &frame)
    }

    fn handle_other_dlc_frame(&mut self, frame: DecodedFrame) -> Result<(), SerialDriverError> {
        if frame.dlci == 0 {
            if frame.frame_type == FRAME_DISC {
                send_frame(
                    &mut self.mux,
                    &self.channel,
                    &encode_u_frame(0, addr_cr(self.initiator, FRAME_UA), FRAME_UA, true),
                )?;
                self.dlcs.clear();
                return Err(SerialDriverError::CommandFailed(
                    "peer closed the RFCOMM session".into(),
                ));
            }
            return Ok(());
        }
        if frame.frame_type == FRAME_DISC {
            send_frame(
                &mut self.mux,
                &self.channel,
                &encode_u_frame(
                    frame.dlci,
                    addr_cr(self.initiator, FRAME_UA),
                    FRAME_UA,
                    true,
                ),
            )?;
            self.dlcs.remove(&frame.dlci);
            return Ok(());
        }
        if frame.frame_type == FRAME_DM {
            self.dlcs.remove(&frame.dlci);
            return Ok(());
        }
        if frame.frame_type == FRAME_UIH
            && let Some(dlc) = self.dlcs.get_mut(&frame.dlci)
        {
            if let Some(credit) = frame.credit {
                dlc.tx_credits = dlc.tx_credits.saturating_add(credit);
            }
            if !frame.info.is_empty() && dlc.inbox.len() < MAX_DLC_INBOX {
                dlc.inbox.push_back(frame.info);
            }
        }
        Ok(())
    }

    fn await_u_frame_session(
        &mut self,
        expected_dlci: u8,
        expected_type: u8,
    ) -> Result<(), SerialDriverError> {
        for _ in 0..MAX_FRAME_ROUNDS {
            let frame = self.recv_frame_answering_mcc()?;
            if frame.dlci != expected_dlci {
                self.handle_other_dlc_frame(frame)?;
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
            if frame.cr != addr_cr(!self.initiator, frame.frame_type) {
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

    /// Reads the next frame, first transparently answering it if it's an
    /// unsolicited peer-initiated `TEST`/`FCON`/`FCOFF`/`RLS`/`RPN`
    /// command (GSM 07.10 expects a prompt response) — every DLCI-0
    /// frame-wait loop in this module routes through this so a peer
    /// issuing one of these mid-exchange is never left hanging,
    /// regardless of what that loop is itself waiting for.
    fn recv_frame_answering_mcc(&mut self) -> Result<DecodedFrame, SerialDriverError> {
        let frame = recv_frame(&mut self.mux, &self.channel, &self.dlcs)?;
        let cfc_enabled = self.dlcs.get(&frame.dlci).is_some_and(|d| d.cfc_enabled);
        debug_assert_eq!(
            frame.credit.is_some(),
            frame.pf && frame.frame_type == FRAME_UIH && frame.dlci != 0 && cfc_enabled,
            "a credit octet is present if and only if PF=1 on a CFC-enabled data UIH frame"
        );
        if frame.dlci == 0
            && frame.frame_type == FRAME_UIH
            && let Some((cmd_type, true, payload)) = decode_mcc(&frame.info)
            && let Some(response) = build_mcc_auto_response(cmd_type, payload)
        {
            self.send_mcc(false, cmd_type, &response)?;
        }
        Ok(frame)
    }

    /// Waits on DLCI 0 for an MCC of `want_type` whose C/R bit is
    /// `want_cr` (`true` for a command, `false` for a response) and
    /// whose payload `decode`s, skipping (not erroring on) a matching
    /// MCC whose payload doesn't — the shared shape behind
    /// [`Self::await_mcc_response`]/[`Self::await_pn_request`].
    fn await_mcc<Out>(
        &mut self,
        want_type: u8,
        want_cr: bool,
        decode: impl Fn(&[u8]) -> Option<Out>,
    ) -> Result<Out, SerialDriverError> {
        for _ in 0..MAX_FRAME_ROUNDS {
            let frame = self.recv_frame_answering_mcc()?;
            if frame.dlci != 0 || frame.frame_type != FRAME_UIH {
                self.handle_other_dlc_frame(frame)?;
                continue;
            }
            let Some((got_type, cr, payload)) = decode_mcc(&frame.info) else {
                continue;
            };
            if got_type != want_type || cr != want_cr {
                continue;
            }
            let Some(value) = decode(payload) else {
                continue;
            };
            return Ok(value);
        }
        Err(SerialDriverError::Malformed(format!(
            "too many RFCOMM frames waiting for MCC type {want_type:#04x}"
        )))
    }

    fn await_mcc_response(&mut self, cmd_type: u8) -> Result<Vec<u8>, SerialDriverError> {
        self.await_mcc(cmd_type, false, |payload| Some(payload.to_vec()))
    }

    fn await_pn_request(&mut self) -> Result<PnParams, SerialDriverError> {
        self.await_mcc(MCC_PN, true, decode_pn)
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
        let peer_pn = decode_pn(&response)
            .ok_or_else(|| SerialDriverError::Malformed("malformed RFCOMM PN response".into()))?;
        if peer_pn.dlci != dlci {
            return Err(SerialDriverError::Malformed(format!(
                "RFCOMM PN response DLCI {} does not match requested DLCI {dlci}",
                peer_pn.dlci
            )));
        }
        if peer_pn.mtu == 0 {
            return Err(SerialDriverError::Malformed(
                "peer negotiated zero RFCOMM MTU".into(),
            ));
        }
        Ok(peer_pn)
    }

    /// Registers a data channel whose SABM was just answered, so that nothing
    /// the peer sends on it is lost, and exchanges MSC on it.
    fn finish_open(&mut self, dlci: u8, state: DlcState) -> Result<(), SerialDriverError> {
        self.dlcs.insert(dlci, state);
        let exchanged = self.exchange_msc(dlci);
        if exchanged.is_err() {
            self.dlcs.remove(&dlci);
        }
        exchanged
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
            let frame = self.recv_frame_answering_mcc()?;
            if frame.dlci != 0 || frame.frame_type != FRAME_UIH {
                self.handle_other_dlc_frame(frame)?;
                if !self.dlcs.contains_key(&dlci) {
                    return Err(SerialDriverError::CommandFailed(format!(
                        "peer closed DLCI {dlci} while it was being opened"
                    )));
                }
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
                if !payload.is_empty() {
                    let Some((peer_dlci, _)) = decode_msc(payload) else {
                        continue;
                    };
                    if peer_dlci != dlci {
                        continue;
                    }
                }
                got_response = true;
            }
        }
        Err(SerialDriverError::Malformed(
            "too many RFCOMM frames exchanging MSC".into(),
        ))
    }

    /// Opens a data channel to `server_channel` (initiator role only —
    /// see the module doc's scope note): `PN` negotiation, then
    /// SABM/UA, then MSC. Any number of these can be open at once, each
    /// on its own `server_channel`.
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
        let dlci = dlci_for_server_channel(server_channel);
        if self.dlcs.contains_key(&dlci) {
            return Err(SerialDriverError::Malformed(format!(
                "RFCOMM server channel {server_channel} is already open on this session"
            )));
        }

        let peer_pn = self.request_pn(dlci)?;
        let cfc_enabled = peer_pn.flow_ctrl == PN_FLOW_CTRL_CFC_ACCEPT;
        let tx_credits = if cfc_enabled { peer_pn.credits } else { 0 };
        let rx_credits = if cfc_enabled { DEFAULT_CREDITS } else { 0 };

        send_frame(
            &mut self.mux,
            &self.channel,
            &encode_u_frame(dlci, addr_cr(self.initiator, FRAME_SABM), FRAME_SABM, true),
        )?;
        self.await_u_frame_session(dlci, FRAME_UA)?;

        let max_mtu = DEFAULT_FRAME_MTU.min(self.channel.peer_mtu().saturating_sub(6).max(1));
        self.finish_open(
            dlci,
            DlcState {
                cfc_enabled,
                tx_credits,
                rx_credits,
                mtu: peer_pn.mtu.min(max_mtu),
                inbox: std::collections::VecDeque::new(),
            },
        )?;
        Ok(())
    }

    /// Accepts an incoming data channel (acceptor role only): waits for
    /// `PN`, accepts it, waits for SABM, replies UA, then MSC. Returns
    /// the server channel number the peer requested. Callable
    /// repeatedly to accept several concurrently open data channels.
    pub fn accept_channel(&mut self) -> Result<u8, SerialDriverError> {
        if self.initiator {
            return Err(SerialDriverError::Malformed(
                "only the RFCOMM session acceptor accepts a data channel in this crate's scope"
                    .into(),
            ));
        }

        let peer_pn = self.await_pn_request()?;
        let dlci = peer_pn.dlci;
        if dlci & 0x01 != 0 || !is_valid_server_channel(dlci >> 1) {
            return Err(SerialDriverError::Malformed(format!(
                "peer requested invalid RFCOMM DLCI {dlci}"
            )));
        }
        if peer_pn.mtu == 0 {
            return Err(SerialDriverError::Malformed(
                "peer proposed zero RFCOMM MTU".into(),
            ));
        }
        if self.dlcs.contains_key(&dlci) {
            return Err(SerialDriverError::Malformed(format!(
                "RFCOMM DLCI {dlci} is already open on this session"
            )));
        }
        let cfc_enabled = peer_pn.flow_ctrl == PN_FLOW_CTRL_CFC_REQUEST;
        let tx_credits = if cfc_enabled { peer_pn.credits } else { 0 };
        let rx_credits = if cfc_enabled { DEFAULT_CREDITS } else { 0 };

        let max_mtu = DEFAULT_FRAME_MTU.min(self.channel.peer_mtu().saturating_sub(6).max(1));
        let response = PnParams {
            dlci,
            flow_ctrl: if cfc_enabled {
                PN_FLOW_CTRL_CFC_ACCEPT
            } else {
                0
            },
            priority: peer_pn.priority,
            ack_timer: peer_pn.ack_timer,
            mtu: peer_pn.mtu.min(max_mtu),
            max_retrans: peer_pn.max_retrans,
            credits: if cfc_enabled { DEFAULT_CREDITS } else { 0 },
        };
        self.send_mcc(false, MCC_PN, &encode_pn(response))?;

        self.await_u_frame_session(dlci, FRAME_SABM)?;
        send_frame(
            &mut self.mux,
            &self.channel,
            &encode_u_frame(dlci, addr_cr(self.initiator, FRAME_UA), FRAME_UA, true),
        )?;

        self.finish_open(
            dlci,
            DlcState {
                cfc_enabled,
                tx_credits,
                rx_credits,
                mtu: response.mtu,
                inbox: std::collections::VecDeque::new(),
            },
        )?;
        Ok(dlci >> 1)
    }

    /// Whether a data channel is currently open for `server_channel`.
    pub fn is_channel_open(&self, server_channel: u8) -> bool {
        let dlci = dlci_for_server_channel(server_channel);
        self.dlcs.contains_key(&dlci)
    }

    /// Sends one UIH data frame on the `server_channel` data DLC. Always
    /// sends with P/F=0 and no credit byte, matching the kernel's own TX
    /// path (`rfcomm_process_tx`) — a credit grant is always its own,
    /// data-free frame (see [`Self::recv`]).
    pub fn send(&mut self, server_channel: u8, payload: &[u8]) -> Result<(), SerialDriverError> {
        let dlci = dlci_for_server_channel(server_channel);
        let cfc_enabled = {
            let dlc = self.dlcs.get(&dlci).ok_or_else(|| {
                SerialDriverError::Malformed(format!(
                    "no RFCOMM data channel open for server channel {server_channel}"
                ))
            })?;
            if payload.len() > usize::from(dlc.mtu) {
                return Err(SerialDriverError::Malformed(format!(
                    "RFCOMM payload ({} bytes) exceeds negotiated DLC MTU ({} bytes)",
                    payload.len(),
                    dlc.mtu
                )));
            }
            if dlc.cfc_enabled && dlc.tx_credits == 0 {
                return Err(SerialDriverError::CommandFailed(
                    "no RFCOMM credits available to send".into(),
                ));
            }
            dlc.cfc_enabled
        };
        let frame = encode_uih_frame(dlci, addr_cr(self.initiator, FRAME_UIH), false, payload)?;
        send_frame(&mut self.mux, &self.channel, &frame)?;
        if cfc_enabled && let Some(dlc) = self.dlcs.get_mut(&dlci) {
            dlc.tx_credits = dlc.tx_credits.saturating_sub(1);
        }
        Ok(())
    }

    /// Waits for the next UIH data frame on the `server_channel` data
    /// DLC, skipping unrelated traffic (including data for any *other*
    /// open DLC — this doesn't drain it, just skips past it, matching
    /// [`crate::l2cap::L2capMux::recv`]'s own per-channel behavior; poll
    /// each open channel separately). If the peer sends DISC for this
    /// channel while waiting, replies UA and returns an error — the
    /// channel is closed either way afterward.
    ///
    /// Also handles credit-based flow control both ways: a credit octet
    /// on any frame (`PF=1`) is added to this DLC's outgoing credit
    /// balance regardless of whether that frame also carried data; once
    /// enough real data frames have been received since the last grant
    /// (tracked via the same low-water mark `rfcomm_process_tx` itself
    /// uses), this crate sends a grant of its own before returning. A
    /// pure credit-grant frame (no data) is absorbed and the loop
    /// continues rather than returning an empty payload.
    pub fn recv(&mut self, server_channel: u8) -> Result<Vec<u8>, SerialDriverError> {
        let dlci = dlci_for_server_channel(server_channel);
        if !self.dlcs.contains_key(&dlci) {
            return Err(SerialDriverError::Malformed(format!(
                "no RFCOMM data channel open for server channel {server_channel}"
            )));
        }
        if let Some(buffered) = self.dlcs.get_mut(&dlci).and_then(|d| d.inbox.pop_front()) {
            return self.finish_rx_data(dlci, buffered);
        }
        for _ in 0..MAX_FRAME_ROUNDS {
            let frame = self.recv_frame_answering_mcc()?;
            if frame.dlci != dlci {
                self.handle_other_dlc_frame(frame)?;
                continue;
            }
            if frame.frame_type == FRAME_DISC {
                send_frame(
                    &mut self.mux,
                    &self.channel,
                    &encode_u_frame(dlci, addr_cr(self.initiator, FRAME_UA), FRAME_UA, true),
                )?;
                self.dlcs.remove(&dlci);
                return Err(SerialDriverError::CommandFailed(
                    "peer closed the RFCOMM data channel".into(),
                ));
            }
            if frame.frame_type == FRAME_DM {
                self.dlcs.remove(&dlci);
                return Err(SerialDriverError::CommandFailed(
                    "peer reset the RFCOMM data channel with DM".into(),
                ));
            }
            if frame.frame_type != FRAME_UIH {
                continue;
            }
            let dlc = self
                .dlcs
                .get_mut(&dlci)
                .expect("checked contains_key above; not removed since (DISC returns early)");
            if let Some(credit) = frame.credit {
                dlc.tx_credits = dlc.tx_credits.saturating_add(credit);
            }
            if frame.info.is_empty() {
                continue; // a pure credit grant, not real data
            }
            return self.finish_rx_data(dlci, frame.info);
        }
        Err(SerialDriverError::Malformed(
            "too many unrelated RFCOMM frames while waiting for channel data".into(),
        ))
    }

    fn finish_rx_data(&mut self, dlci: u8, info: Vec<u8>) -> Result<Vec<u8>, SerialDriverError> {
        let grant_needed = {
            let Some(dlc) = self.dlcs.get_mut(&dlci) else {
                return Ok(info);
            };
            if dlc.cfc_enabled {
                dlc.rx_credits = dlc.rx_credits.saturating_sub(1);
                if dlc.rx_credits <= CREDIT_REPLENISH_THRESHOLD {
                    debug_assert!(
                        dlc.rx_credits <= RFCOMM_MAX_CREDITS,
                        "rx_credits only ever counts down from RFCOMM_MAX_CREDITS"
                    );
                    let grant = RFCOMM_MAX_CREDITS - dlc.rx_credits;
                    dlc.rx_credits = RFCOMM_MAX_CREDITS;
                    Some(grant)
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some(grant) = grant_needed {
            let credit_frame = encode_credit_frame(dlci, addr_cr(self.initiator, FRAME_UIH), grant);
            send_frame(&mut self.mux, &self.channel, &credit_frame)?;
        }
        Ok(info)
    }

    /// Sends an RFCOMM `TEST` command (loopback pattern check,
    /// `rfcomm_send_test`) and returns the peer's echoed payload.
    pub fn send_test(&mut self, pattern: &[u8]) -> Result<Vec<u8>, SerialDriverError> {
        self.send_mcc(true, MCC_TEST, pattern)?;
        self.await_mcc_response(MCC_TEST)
    }

    /// Queries the peer's current RFCOMM line settings (`RPN`, 1-byte
    /// query form).
    pub fn query_rpn(&mut self, dlci: u8) -> Result<RpnSettings, SerialDriverError> {
        self.send_mcc(true, MCC_RPN, &[encode_address(dlci, true)])?;
        let response = self.await_mcc_response(MCC_RPN)?;
        decode_rpn_full(&response)
            .map(|(_, settings)| settings)
            .ok_or_else(|| SerialDriverError::Malformed("malformed RFCOMM RPN response".into()))
    }

    /// Requests new RFCOMM line settings for `dlci` and returns what the
    /// peer actually accepted — a field it doesn't support comes back
    /// corrected, with its bit cleared in the returned
    /// [`RpnSettings::param_mask`], per GSM 07.10's own negotiation
    /// semantics, not as an error.
    pub fn set_rpn(
        &mut self,
        dlci: u8,
        requested: RpnSettings,
    ) -> Result<RpnSettings, SerialDriverError> {
        self.send_mcc(true, MCC_RPN, &encode_rpn(dlci, requested))?;
        let response = self.await_mcc_response(MCC_RPN)?;
        decode_rpn_full(&response)
            .map(|(_, settings)| settings)
            .ok_or_else(|| SerialDriverError::Malformed("malformed RFCOMM RPN response".into()))
    }

    /// Reports RFCOMM line status (`RLS`) for `dlci` and waits for the
    /// peer's acknowledgement (GSM 07.10 requires echoing it back;
    /// verified against `rfcomm_recv_rls`'s `rfcomm_send_rls(s, 0, dlci,
    /// rls->status)`).
    pub fn send_rls(&mut self, dlci: u8, status: u8) -> Result<(), SerialDriverError> {
        self.send_mcc(true, MCC_RLS, &encode_rls(dlci, status))?;
        self.await_mcc_response(MCC_RLS).map(|_| ())
    }

    /// Sends an RFCOMM `FCON` (flow control on) command and waits for
    /// the peer's acknowledgement.
    pub fn send_fcon(&mut self) -> Result<(), SerialDriverError> {
        self.send_mcc(true, MCC_FCON, &[])?;
        self.await_mcc_response(MCC_FCON).map(|_| ())
    }

    /// Sends an RFCOMM `FCOFF` (flow control off) command and waits for
    /// the peer's acknowledgement.
    pub fn send_fcoff(&mut self) -> Result<(), SerialDriverError> {
        self.send_mcc(true, MCC_FCOFF, &[])?;
        self.await_mcc_response(MCC_FCOFF).map(|_| ())
    }

    /// Closes the `server_channel` data channel: DISC/UA on its DLCI.
    pub fn close_channel(&mut self, server_channel: u8) -> Result<(), SerialDriverError> {
        let dlci = dlci_for_server_channel(server_channel);
        if !self.dlcs.contains_key(&dlci) {
            return Err(SerialDriverError::Malformed(format!(
                "no RFCOMM data channel open for server channel {server_channel}"
            )));
        }
        send_frame(
            &mut self.mux,
            &self.channel,
            &encode_u_frame(dlci, addr_cr(self.initiator, FRAME_DISC), FRAME_DISC, true),
        )?;
        self.await_u_frame_session(dlci, FRAME_UA)?;
        self.dlcs.remove(&dlci);
        Ok(())
    }

    /// Closes the multiplexer session: DISC/UA on DLCI 0. Every data
    /// channel must already be closed via [`Self::close_channel`].
    pub fn close(mut self) -> Result<(), SerialDriverError> {
        if !self.dlcs.is_empty() {
            return Err(SerialDriverError::Malformed(
                "close every RFCOMM data channel before closing the session".into(),
            ));
        }
        send_frame(
            &mut self.mux,
            &self.channel,
            &encode_u_frame(0, addr_cr(self.initiator, FRAME_DISC), FRAME_DISC, true),
        )?;
        self.await_u_frame_session(0, FRAME_UA)?;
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
        assert_eq!(encode_length(0).unwrap(), vec![0x01]);
        assert_eq!(encode_length(127).unwrap(), vec![0xff]);
        assert_eq!(decode_length(&[0xff]), Some((127, 1)));
    }

    #[test]
    fn encode_length_uses_the_2_byte_form_over_127() {
        let encoded = encode_length(200).unwrap();
        assert_eq!(encoded.len(), 2);
        assert_eq!(decode_length(&encoded), Some((200, 2)));
    }

    #[test]
    fn u_frame_round_trips_through_decode() {
        let frame = encode_u_frame(3, true, FRAME_SABM, true);
        let decoded = decode_frame(&frame, false).unwrap();
        assert_eq!(decoded.dlci, 3);
        assert!(decoded.cr);
        assert_eq!(decoded.frame_type, FRAME_SABM);
        assert!(decoded.pf);
        assert!(decoded.info.is_empty());
    }

    #[test]
    fn uih_frame_round_trips_with_an_information_field() {
        let frame = encode_uih_frame(7, false, false, b"hello rfcomm").unwrap();
        let decoded = decode_frame(&frame, false).unwrap();
        assert_eq!(decoded.dlci, 7);
        assert!(!decoded.cr);
        assert_eq!(decoded.frame_type, FRAME_UIH);
        assert_eq!(decoded.info, b"hello rfcomm");
    }

    #[test]
    fn uih_frame_round_trips_with_a_long_information_field_using_2_byte_length() {
        let payload = vec![0xABu8; 200];
        let frame = encode_uih_frame(1, true, false, &payload).unwrap();
        let decoded = decode_frame(&frame, false).unwrap();
        assert_eq!(decoded.info, payload);
    }

    #[test]
    fn uih_frame_with_pf_carries_a_trailing_credit_octet_outside_the_length_field() {
        let frame = encode_credit_frame(3, true, 9);
        let decoded = decode_frame(&frame, true).unwrap();
        assert_eq!(decoded.dlci, 3);
        assert_eq!(decoded.frame_type, FRAME_UIH);
        assert!(decoded.pf);
        assert!(decoded.info.is_empty());
        assert_eq!(decoded.credit, Some(9));
    }

    #[test]
    fn decode_frame_rejects_a_bad_fcs() {
        let mut frame = encode_u_frame(0, true, FRAME_SABM, true);
        *frame.last_mut().unwrap() ^= 0xFF;
        assert!(matches!(
            decode_frame(&frame, false),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn decode_frame_rejects_an_information_field_on_a_non_uih_frame() {
        // Hand-build a SABM-typed frame with a nonzero-length info field
        // (something a real peer should never send).
        let addr = encode_address(0, true);
        let ctrl = encode_control(FRAME_SABM, true);
        let len = encode_length(3).unwrap();
        let mut frame = vec![addr, ctrl];
        frame.extend_from_slice(&len);
        frame.extend_from_slice(b"bad");
        frame.push(fcs_byte(&[addr, ctrl, *len.first().unwrap()]));
        assert!(matches!(
            decode_frame(&frame, false),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn mcc_round_trips_command_and_response() {
        let cmd = encode_mcc(true, MCC_PN, &[1, 2, 3]).unwrap();
        let (cmd_type, cr, payload) = decode_mcc(&cmd).unwrap();
        assert_eq!(cmd_type, MCC_PN);
        assert!(cr);
        assert_eq!(payload, &[1, 2, 3]);

        let rsp = encode_mcc(false, MCC_MSC, &[9]).unwrap();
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
    fn rls_round_trips_dlci_and_status() {
        let encoded = encode_rls(5, 0x0e);
        let (dlci, status) = decode_rls(&encoded).unwrap();
        assert_eq!(dlci, 5);
        assert_eq!(status, 0x0e);
    }

    fn sample_rpn(param_mask: u16) -> RpnSettings {
        RpnSettings {
            bit_rate: RFCOMM_RPN_BR_9600,
            data_bits: RFCOMM_RPN_DATA_8,
            stop_bits: RFCOMM_RPN_STOP_1,
            parity: RFCOMM_RPN_PARITY_NONE,
            flow_ctrl: RFCOMM_RPN_FLOW_NONE,
            xon_char: RFCOMM_RPN_XON_CHAR,
            xoff_char: RFCOMM_RPN_XOFF_CHAR,
            param_mask,
        }
    }

    #[test]
    fn rpn_round_trips_all_fields() {
        let settings = sample_rpn(RFCOMM_RPN_PM_ALL);
        let encoded = encode_rpn(2, settings);
        let (dlci, decoded) = decode_rpn_full(&encoded).unwrap();
        assert_eq!(dlci, 2);
        assert_eq!(decoded, settings);
    }

    #[test]
    fn negotiate_rpn_accepts_a_request_matching_the_only_supported_values() {
        let requested = sample_rpn(RFCOMM_RPN_PM_BITRATE | RFCOMM_RPN_PM_DATA);
        let result = negotiate_rpn(requested);
        assert_eq!(result.bit_rate, RFCOMM_RPN_BR_9600);
        assert_eq!(result.data_bits, RFCOMM_RPN_DATA_8);
        // Both requested fields matched, so neither bit is cleared.
        assert_eq!(
            result.param_mask,
            RFCOMM_RPN_PM_ALL // untouched fields stay in the response mask
        );
    }

    #[test]
    fn negotiate_rpn_corrects_an_unsupported_value_and_clears_its_mask_bit() {
        let mut requested = sample_rpn(RFCOMM_RPN_PM_BITRATE);
        requested.bit_rate = 0x7; // RFCOMM_RPN_BR_115200, not the supported 9600
        let result = negotiate_rpn(requested);
        assert_eq!(result.bit_rate, RFCOMM_RPN_BR_9600);
        assert_eq!(result.param_mask & RFCOMM_RPN_PM_BITRATE, 0);
    }

    #[test]
    fn negotiate_rpn_leaves_unset_fields_at_zero() {
        let requested = sample_rpn(RFCOMM_RPN_PM_STOP);
        let result = negotiate_rpn(requested);
        assert_eq!(result.bit_rate, 0);
        assert_eq!(result.xon_char, 0);
        assert_eq!(result.stop_bits, RFCOMM_RPN_STOP_1);
    }

    #[test]
    fn build_rpn_response_answers_a_1_byte_query_with_defaults() {
        let (dlci, settings) = build_rpn_response(&[encode_address(4, true)]).unwrap();
        assert_eq!(dlci, 4);
        assert_eq!(settings, rpn_defaults());
    }

    #[test]
    fn build_mcc_auto_response_echoes_test_verbatim() {
        let response = build_mcc_auto_response(MCC_TEST, b"ping").unwrap();
        assert_eq!(response, b"ping");
    }

    #[test]
    fn build_mcc_auto_response_is_empty_for_fcon_and_fcoff() {
        assert_eq!(
            build_mcc_auto_response(MCC_FCON, &[]).unwrap(),
            Vec::<u8>::new()
        );
        assert_eq!(
            build_mcc_auto_response(MCC_FCOFF, &[]).unwrap(),
            Vec::<u8>::new()
        );
    }

    #[test]
    fn build_mcc_auto_response_echoes_rls_status_unmodified() {
        let request = encode_rls(6, 0x02);
        let response = build_mcc_auto_response(MCC_RLS, &request).unwrap();
        assert_eq!(decode_rls(&response), Some((6, 0x02)));
    }

    #[test]
    fn build_mcc_auto_response_is_none_for_pn_and_msc() {
        // PN/MSC are only ever exchanged as part of an explicit channel
        // open/accept, driven by request_pn/await_pn_request/exchange_msc
        // directly — not auto-answered as unsolicited commands.
        assert!(build_mcc_auto_response(MCC_PN, &[0u8; 8]).is_none());
        assert!(build_mcc_auto_response(MCC_MSC, &encode_msc(1, DEFAULT_V24_SIGNALS)).is_none());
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
    use crate::l2cap;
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

    /// The shape of a frame *we* send: addressed to the peer's channel
    /// (`REMOTE_L2CAP_CID`), unlike [`data_frame`] (inbound, addressed
    /// to our own `LOCAL_L2CAP_CID`).
    fn outbound_data_frame(payload: &[u8]) -> Vec<u8> {
        acl_packet(ACL_HANDLE, &l2cap_pdu(REMOTE_L2CAP_CID, payload))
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
        let mcc = encode_mcc(cr, cmd_type, payload).unwrap();
        encode_uih_frame(0, addr_cr(peer_initiator, FRAME_UIH), false, &mcc).unwrap()
    }

    fn peer_data_frame(peer_initiator: bool, dlci: u8, payload: &[u8]) -> Vec<u8> {
        encode_uih_frame(dlci, addr_cr(peer_initiator, FRAME_UIH), false, payload).unwrap()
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
        let mut mux = l2cap::L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = mux.connect_channel(l2cap::PSM_RFCOMM).unwrap();
        let mut session = RfcommSession::open(mux, channel, true).unwrap();

        session.open_channel(SERVER_CHANNEL).unwrap();
        assert!(session.is_channel_open(SERVER_CHANNEL));
        assert_eq!(session.recv(SERVER_CHANNEL).unwrap(), b"hello rfcomm");
        session.close_channel(SERVER_CHANNEL).unwrap();
        assert!(!session.is_channel_open(SERVER_CHANNEL));
        session.close().unwrap();
    }

    #[test]
    fn data_on_an_open_channel_survives_opening_another() {
        // Where the peer's frame arrives among its answers for the second channel.
        for position in 0..4 {
            let mut inbound = l2cap_handshake_bytes();
            inbound.extend(data_frame(&peer_u_frame(false, 0, FRAME_UA)));
            for channel in [1u8, 2] {
                let dlci = channel << 1;
                let pn = PnParams {
                    dlci,
                    flow_ctrl: 0,
                    priority: 0,
                    ack_timer: 0,
                    mtu: DEFAULT_FRAME_MTU,
                    max_retrans: 0,
                    credits: 0,
                };
                let msc = encode_msc(dlci, DEFAULT_V24_SIGNALS);
                let mut frames = vec![
                    peer_mcc_frame(false, false, MCC_PN, &encode_pn(pn)),
                    peer_u_frame(false, dlci, FRAME_UA),
                    peer_mcc_frame(false, false, MCC_MSC, &[]),
                    peer_mcc_frame(false, true, MCC_MSC, &msc),
                ];
                if channel == 2 {
                    frames.insert(position, peer_data_frame(false, 2, b"early"));
                    // Data on the new channel, sent as soon as it exists.
                    frames.insert(4, peer_data_frame(false, dlci, b"first"));
                }
                for frame in frames {
                    inbound.extend(data_frame(&frame));
                }
            }
            inbound.extend(data_frame(&peer_data_frame(false, 2, b"later")));

            let mut transport = MockTransport::new(&inbound);
            let mut hci = HciController::new(&mut transport);
            let mut mux = l2cap::L2capMux::new(&mut hci, ACL_HANDLE);
            let channel = mux.connect_channel(l2cap::PSM_RFCOMM).unwrap();
            let mut session = RfcommSession::open(mux, channel, true).unwrap();
            session.open_channel(1).unwrap();
            session.open_channel(2).unwrap();
            assert_eq!(session.recv(1).unwrap(), b"early", "position {position}");
            assert_eq!(session.recv(2).unwrap(), b"first", "position {position}");
            assert_eq!(session.recv(1).unwrap(), b"later", "position {position}");
        }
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
        let mut mux = l2cap::L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = mux.accept_channel(l2cap::PSM_RFCOMM).unwrap();
        let mut session = RfcommSession::open(mux, channel, false).unwrap();

        let accepted_channel = session.accept_channel().unwrap();
        assert_eq!(accepted_channel, SERVER_CHANNEL);
        assert_eq!(session.recv(SERVER_CHANNEL).unwrap(), b"ping");
        session.send(SERVER_CHANNEL, b"pong").unwrap();
        session.close_channel(SERVER_CHANNEL).unwrap();
    }

    #[test]
    fn open_channel_rejects_an_out_of_range_server_channel() {
        let mut inbound = l2cap_handshake_bytes();
        inbound.extend_from_slice(&data_frame(&peer_u_frame(false, 0, FRAME_UA)));

        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let mut mux = l2cap::L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = mux.connect_channel(l2cap::PSM_RFCOMM).unwrap();
        let mut session = RfcommSession::open(mux, channel, true).unwrap();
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
        let mut mux = l2cap::L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = mux.accept_channel(l2cap::PSM_RFCOMM).unwrap();
        let mut session = RfcommSession::open(mux, channel, false).unwrap();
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
        let mut mux = l2cap::L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = mux.connect_channel(l2cap::PSM_RFCOMM).unwrap();
        let mut session = RfcommSession::open(mux, channel, true).unwrap();
        session.open_channel(SERVER_CHANNEL).unwrap();

        session.send(SERVER_CHANNEL, b"one").unwrap();
        session.send(SERVER_CHANNEL, b"two").unwrap();
        assert!(matches!(
            session.send(SERVER_CHANNEL, b"three"),
            Err(SerialDriverError::CommandFailed(_))
        ));
    }

    #[test]
    fn send_without_an_open_channel_is_an_error() {
        let mut inbound = l2cap_handshake_bytes();
        inbound.extend_from_slice(&data_frame(&peer_u_frame(false, 0, FRAME_UA)));

        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let mut mux = l2cap::L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = mux.connect_channel(l2cap::PSM_RFCOMM).unwrap();
        let mut session = RfcommSession::open(mux, channel, true).unwrap();
        assert!(matches!(
            session.send(1, b"data"),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    fn no_cfc_handshake_bytes(dlci: u8) -> Vec<u8> {
        let mut bytes = l2cap_handshake_bytes();
        bytes.extend_from_slice(&data_frame(&peer_u_frame(false, 0, FRAME_UA)));
        let peer_pn_response = PnParams {
            dlci,
            flow_ctrl: 0,
            priority: 0,
            ack_timer: 0,
            mtu: DEFAULT_FRAME_MTU,
            max_retrans: 0,
            credits: 0,
        };
        bytes.extend_from_slice(&data_frame(&peer_mcc_frame(
            false,
            false,
            MCC_PN,
            &encode_pn(peer_pn_response),
        )));
        bytes.extend_from_slice(&data_frame(&peer_u_frame(false, dlci, FRAME_UA)));
        bytes.extend_from_slice(&data_frame(&peer_mcc_frame(false, false, MCC_MSC, &[])));
        bytes.extend_from_slice(&data_frame(&peer_mcc_frame(
            false,
            true,
            MCC_MSC,
            &encode_msc(dlci, DEFAULT_V24_SIGNALS),
        )));
        bytes
    }

    #[test]
    fn send_test_round_trips_the_pattern() {
        const SERVER_CHANNEL: u8 = 1;
        const DLCI: u8 = SERVER_CHANNEL << 1;

        let mut inbound = no_cfc_handshake_bytes(DLCI);
        inbound.extend_from_slice(&data_frame(&peer_mcc_frame(
            false, false, MCC_TEST, b"ping",
        )));

        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let mut mux = l2cap::L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = mux.connect_channel(l2cap::PSM_RFCOMM).unwrap();
        let mut session = RfcommSession::open(mux, channel, true).unwrap();
        session.open_channel(SERVER_CHANNEL).unwrap();
        assert_eq!(session.send_test(b"ping").unwrap(), b"ping");
    }

    #[test]
    fn query_rpn_returns_the_peers_defaults() {
        const SERVER_CHANNEL: u8 = 1;
        const DLCI: u8 = SERVER_CHANNEL << 1;

        let mut inbound = no_cfc_handshake_bytes(DLCI);
        inbound.extend_from_slice(&data_frame(&peer_mcc_frame(
            false,
            false,
            MCC_RPN,
            &encode_rpn(DLCI, rpn_defaults()),
        )));

        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let mut mux = l2cap::L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = mux.connect_channel(l2cap::PSM_RFCOMM).unwrap();
        let mut session = RfcommSession::open(mux, channel, true).unwrap();
        session.open_channel(SERVER_CHANNEL).unwrap();
        assert_eq!(session.query_rpn(DLCI).unwrap(), rpn_defaults());
    }

    #[test]
    fn set_rpn_reports_a_corrected_field_with_its_mask_bit_cleared() {
        const SERVER_CHANNEL: u8 = 1;
        const DLCI: u8 = SERVER_CHANNEL << 1;

        let mut requested = sample_rpn(RFCOMM_RPN_PM_BITRATE);
        requested.bit_rate = 0x7; // unsupported
        let corrected = negotiate_rpn(requested);

        let mut inbound = no_cfc_handshake_bytes(DLCI);
        inbound.extend_from_slice(&data_frame(&peer_mcc_frame(
            false,
            false,
            MCC_RPN,
            &encode_rpn(DLCI, corrected),
        )));

        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let mut mux = l2cap::L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = mux.connect_channel(l2cap::PSM_RFCOMM).unwrap();
        let mut session = RfcommSession::open(mux, channel, true).unwrap();
        session.open_channel(SERVER_CHANNEL).unwrap();
        let result = session.set_rpn(DLCI, requested).unwrap();
        assert_eq!(result.bit_rate, RFCOMM_RPN_BR_9600);
        assert_eq!(result.param_mask & RFCOMM_RPN_PM_BITRATE, 0);
    }

    #[test]
    fn send_rls_and_flow_signals_round_trip_an_acknowledgement() {
        const SERVER_CHANNEL: u8 = 1;
        const DLCI: u8 = SERVER_CHANNEL << 1;

        let mut inbound = no_cfc_handshake_bytes(DLCI);
        inbound.extend_from_slice(&data_frame(&peer_mcc_frame(
            false,
            false,
            MCC_RLS,
            &encode_rls(DLCI, 0x02),
        )));
        inbound.extend_from_slice(&data_frame(&peer_mcc_frame(false, false, MCC_FCON, &[])));
        inbound.extend_from_slice(&data_frame(&peer_mcc_frame(false, false, MCC_FCOFF, &[])));

        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let mut mux = l2cap::L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = mux.connect_channel(l2cap::PSM_RFCOMM).unwrap();
        let mut session = RfcommSession::open(mux, channel, true).unwrap();
        session.open_channel(SERVER_CHANNEL).unwrap();
        session.send_rls(DLCI, 0x02).unwrap();
        session.send_fcon().unwrap();
        session.send_fcoff().unwrap();
    }

    #[test]
    fn recv_auto_answers_an_unsolicited_peer_initiated_test_command() {
        const SERVER_CHANNEL: u8 = 1;
        const DLCI: u8 = SERVER_CHANNEL << 1;

        let mut inbound = no_cfc_handshake_bytes(DLCI);
        // The peer issues an unsolicited TEST command on DLCI 0 while we
        // wait for data, then follows up with the real data.
        inbound.extend_from_slice(&data_frame(&peer_mcc_frame(false, true, MCC_TEST, b"ping")));
        inbound.extend_from_slice(&data_frame(&peer_data_frame(false, DLCI, b"real data")));

        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let mut mux = l2cap::L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = mux.connect_channel(l2cap::PSM_RFCOMM).unwrap();
        let mut session = RfcommSession::open(mux, channel, true).unwrap();
        session.open_channel(SERVER_CHANNEL).unwrap();
        assert_eq!(session.recv(SERVER_CHANNEL).unwrap(), b"real data");

        // `peer_mcc_frame(true, ...)` builds the same bytes our own
        // initiator-role response would (`addr_cr(true, FRAME_UIH)`).
        let expected_response =
            outbound_data_frame(&peer_mcc_frame(true, false, MCC_TEST, b"ping"));
        assert!(
            transport
                .outbound
                .windows(expected_response.len())
                .any(|w| w == expected_response)
        );
    }

    #[test]
    fn recv_sends_a_credit_grant_once_the_low_water_mark_is_reached() {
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
            credits: DEFAULT_CREDITS,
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
        inbound.extend_from_slice(&data_frame(&peer_data_frame(false, DLCI, b"x")));

        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let mut mux = l2cap::L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = mux.connect_channel(l2cap::PSM_RFCOMM).unwrap();
        let mut session = RfcommSession::open(mux, channel, true).unwrap();
        session.open_channel(SERVER_CHANNEL).unwrap();

        assert_eq!(session.recv(SERVER_CHANNEL).unwrap(), b"x");

        // rx_credits started at DEFAULT_CREDITS(7), dropped to 6 on this
        // one data frame — already at/under the low-water mark (10) — so
        // a grant of RFCOMM_MAX_CREDITS(40) - 6 = 34 must have been sent.
        let expected_grant =
            outbound_data_frame(&encode_credit_frame(DLCI, addr_cr(true, FRAME_UIH), 34));
        assert!(
            transport
                .outbound
                .windows(expected_grant.len())
                .any(|w| w == expected_grant)
        );
    }

    #[test]
    fn recv_applies_a_peer_sent_credit_grant_to_tx_credits() {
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
        // Peer grants 5 more tx credits (data-free UIH, PF=1), then sends
        // real data.
        inbound.extend_from_slice(&data_frame(&encode_credit_frame(
            DLCI,
            addr_cr(false, FRAME_UIH),
            5,
        )));
        inbound.extend_from_slice(&data_frame(&peer_data_frame(false, DLCI, b"hi")));

        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let mut mux = l2cap::L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = mux.connect_channel(l2cap::PSM_RFCOMM).unwrap();
        let mut session = RfcommSession::open(mux, channel, true).unwrap();
        session.open_channel(SERVER_CHANNEL).unwrap();

        session.send(SERVER_CHANNEL, b"one").unwrap();
        session.send(SERVER_CHANNEL, b"two").unwrap();
        assert!(matches!(
            session.send(SERVER_CHANNEL, b"three"),
            Err(SerialDriverError::CommandFailed(_))
        ));

        assert_eq!(session.recv(SERVER_CHANNEL).unwrap(), b"hi");
        // The 5-credit grant absorbed during recv() must have replenished
        // tx_credits — previously silently discarded, leaving `send`
        // permanently stuck once the initial PN grant ran out.
        session.send(SERVER_CHANNEL, b"now-works").unwrap();
    }

    #[test]
    fn uih_frame_with_pf_and_data_parses_credit_before_info() {
        let addr = encode_address(4, true);
        let ctrl = encode_control(FRAME_UIH, true);
        let len = encode_length(5).unwrap();
        let fcs = fcs_byte(&[addr, ctrl]);
        let mut frame = vec![addr, ctrl];
        frame.extend_from_slice(&len);
        frame.push(7); // credit octet before info
        frame.extend_from_slice(b"hello");
        frame.push(fcs);

        let decoded = decode_frame(&frame, true).unwrap();
        assert_eq!(decoded.credit, Some(7));
        assert_eq!(decoded.info, b"hello");
    }

    #[test]
    fn uih_frame_with_pf_does_not_parse_credit_when_dlci_zero_or_cfc_disabled() {
        let frame_dlci0 = encode_uih_frame(0, true, true, b"abc").unwrap();
        let decoded0 = decode_frame(&frame_dlci0, true).unwrap();
        assert_eq!(decoded0.credit, None);
        assert_eq!(decoded0.info, b"abc");

        let frame_no_cfc = encode_uih_frame(4, true, true, b"abc").unwrap();
        let decoded_no_cfc = decode_frame(&frame_no_cfc, false).unwrap();
        assert_eq!(decoded_no_cfc.credit, None);
        assert_eq!(decoded_no_cfc.info, b"abc");
    }

    #[test]
    fn encode_rpn_sets_ea_and_cr_bits_on_address_byte() {
        let encoded = encode_rpn(4, rpn_defaults());
        assert_eq!(encoded.first().copied(), Some(encode_address(4, true)));
        let (dlci, decoded) = decode_rpn_full(&encoded).unwrap();
        assert_eq!(dlci, 4);
        assert_eq!(decoded, rpn_defaults());
    }

    #[test]
    fn send_rejects_payload_exceeding_negotiated_mtu_without_consuming_credit() {
        const SERVER_CHANNEL: u8 = 1;
        const DLCI: u8 = SERVER_CHANNEL << 1;

        let peer_pn_response = PnParams {
            dlci: DLCI,
            flow_ctrl: PN_FLOW_CTRL_CFC_ACCEPT,
            priority: 0,
            ack_timer: 0,
            mtu: 4,
            max_retrans: 0,
            credits: 1,
        };
        let mut inbound = l2cap_handshake_bytes();
        inbound.extend_from_slice(&data_frame(&peer_u_frame(false, 0, FRAME_UA)));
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
        let mut mux = l2cap::L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = mux.connect_channel(l2cap::PSM_RFCOMM).unwrap();
        let mut session = RfcommSession::open(mux, channel, true).unwrap();
        session.open_channel(SERVER_CHANNEL).unwrap();

        assert!(matches!(
            session.send(SERVER_CHANNEL, b"12345"),
            Err(SerialDriverError::Malformed(_))
        ));
        // The 1 credit must still be available after the MTU rejection.
        session.send(SERVER_CHANNEL, b"1234").unwrap();
    }

    #[test]
    fn accept_channel_rejects_odd_or_out_of_range_dlci() {
        let mut inbound = l2cap_handshake_bytes();
        inbound.extend_from_slice(&data_frame(&peer_u_frame(true, 0, FRAME_SABM)));
        inbound.extend_from_slice(&data_frame(&peer_mcc_frame(
            true,
            true,
            MCC_PN,
            &encode_pn(PnParams {
                dlci: 3, // odd DLCI is invalid
                flow_ctrl: 0,
                priority: 0,
                ack_timer: 0,
                mtu: 128,
                max_retrans: 0,
                credits: 0,
            }),
        )));

        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let mut mux = l2cap::L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = mux.connect_channel(l2cap::PSM_RFCOMM).unwrap();
        let mut session = RfcommSession::open(mux, channel, false).unwrap();

        assert!(matches!(
            session.accept_channel(),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn request_pn_rejects_mismatched_response_dlci() {
        const SERVER_CHANNEL: u8 = 1;
        const DLCI: u8 = SERVER_CHANNEL << 1;

        let mut inbound = l2cap_handshake_bytes();
        inbound.extend_from_slice(&data_frame(&peer_u_frame(false, 0, FRAME_UA)));
        inbound.extend_from_slice(&data_frame(&peer_mcc_frame(
            false,
            false,
            MCC_PN,
            &encode_pn(PnParams {
                dlci: DLCI + 2, // wrong DLCI
                flow_ctrl: 0,
                priority: 0,
                ack_timer: 0,
                mtu: 128,
                max_retrans: 0,
                credits: 0,
            }),
        )));

        let mut transport = MockTransport::new(&inbound);
        let mut hci = HciController::new(&mut transport);
        let mut mux = l2cap::L2capMux::new(&mut hci, ACL_HANDLE);
        let channel = mux.connect_channel(l2cap::PSM_RFCOMM).unwrap();
        let mut session = RfcommSession::open(mux, channel, true).unwrap();

        assert!(matches!(
            session.open_channel(SERVER_CHANNEL),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    proptest::proptest! {
        #[test]
        fn decode_frame_never_panics(
            raw in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..96),
            cfc in proptest::prelude::any::<bool>(),
        ) {
            let _ = decode_frame(&raw, cfc);
        }
    }
}
