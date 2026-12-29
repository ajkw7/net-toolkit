//! ASH (Asynchronous Serial Host): the real link-reliability layer beneath
//! EZSP-over-UART's frame format (see [`crate::ezsp`]). Unlike the plain
//! flag/escape byte-stuffing [`crate::hdlc`] provides for [`crate::spinel`]
//! and (previously) this crate's EZSP transport, this is actual ASH:
//! `DATA`/`ACK`/`NAK`/`RST`/`RSTACK`/`ERROR` control-byte framing, ASH's own
//! 8-bit LFSR data randomization, byte-stuffing over ASH's full six-byte
//! reserved set (not just flag/escape), and a sequence-numbered send/receive
//! path that resends a `DATA` frame on `NAK` or timeout.
//!
//! Reference: Silicon Labs UG101 (UART Gateway Protocol Reference: ASH),
//! cross-checked against the `zigpy/bellows` reference implementation for
//! the exact control-byte bit layout, randomization seed/feedback, and the
//! CRC-over-randomized-data ordering (CRC is computed over the control byte
//! plus the *already-randomized* data, both when sending and when verifying
//! on receipt — derandomization happens only after the CRC check passes).
//!
//! [`AshHost::connect`] defaults to a window size of one (stop-and-wait
//! ARQ): this crate's own EZSP usage is inherently request/response, so
//! there's never more than one unacknowledged frame to pipeline, and real
//! EZSP NCPs agree — `zigpy/bellows` hardcodes its window to 1 with a
//! comment that raising it crashes real NCP firmware. The mechanism isn't
//! limited to that default: ASH's real sliding window (UG101's "txK") is
//! available via [`AshHost::connect_with_window`]/[`AshHost::send_batch`]
//! for a caller whose NCP can take it — several `DATA` frames pipelined at
//! once, a single cumulative `ACK` releasing all of them, and a `NAK` or
//! timeout triggering Go-Back-N retransmission of everything still
//! outstanding (verified against `bellows`'
//! `_handle_ack`/`nak_frame_received`, not just this module's own
//! encode/decode). Software flow control (XON/XOFF) is acted on too — a
//! `DATA` send blocks (boundedly) while paused by an `XOFF` byte until an
//! `XON` clears it — though real NCPs essentially never exercise this
//! either (`bellows` recognizes both bytes but doesn't act on them).

use std::collections::VecDeque;
use std::io::{Read, Write};

use crate::error::SerialDriverError;
use crate::hdlc::crc16_ccitt;
use crate::serial_transport::{map_io_err, read_byte};

const FLAG: u8 = 0x7E;
const ESCAPE: u8 = 0x7D;
const XON: u8 = 0x11;
const XOFF: u8 = 0x13;
const SUBSTITUTE: u8 = 0x18;
const CANCEL: u8 = 0x1A;
const STUFF_XOR: u8 = 0x20;

/// The LFSR's starting value (UG101 §"Data Randomization").
const RANDOMIZE_START: u8 = 0x42;
/// The LFSR's feedback constant, applied when the shifted-out bit is 1.
const RANDOMIZE_FEEDBACK: u8 = 0xB8;

fn is_reserved(b: u8) -> bool {
    matches!(b, FLAG | ESCAPE | XON | XOFF | SUBSTITUTE | CANCEL)
}

/// Byte-stuffs `bytes` over ASH's full reserved-byte set (flag, escape,
/// XON, XOFF, substitute, cancel) — a superset of [`crate::hdlc::stuff`]'s
/// flag/escape-only set, since a raw XON/XOFF/substitute/cancel byte
/// inside frame content would otherwise be misread as one of those
/// control signals by [`read_frame`].
fn stuff(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    for &b in bytes {
        if is_reserved(b) {
            out.push(ESCAPE);
            out.push(b ^ STUFF_XOR);
        } else {
            out.push(b);
        }
    }
    out
}

/// Reverses [`stuff`]. `bytes` must not include the delimiting flag bytes —
/// [`read_frame`] already strips those.
fn unstuff(bytes: &[u8]) -> Result<Vec<u8>, SerialDriverError> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut escaped = false;
    for &b in bytes {
        if escaped {
            out.push(b ^ STUFF_XOR);
            escaped = false;
        } else if b == ESCAPE {
            escaped = true;
        } else {
            out.push(b);
        }
    }
    if escaped {
        return Err(SerialDriverError::Malformed(
            "ASH frame ends mid-escape".into(),
        ));
    }
    Ok(out)
}

/// XORs `data` with ASH's data-randomization LFSR keystream. Self-inverse
/// (the same function both randomizes on send and derandomizes on
/// receive), since XOR with the same keystream undoes itself.
fn randomize(data: &[u8]) -> Vec<u8> {
    let mut rand = RANDOMIZE_START;
    let mut out = Vec::with_capacity(data.len());
    for &b in data {
        out.push(b ^ rand);
        rand = if rand & 1 == 1 {
            (rand >> 1) ^ RANDOMIZE_FEEDBACK
        } else {
            rand >> 1
        };
    }
    out
}

/// Bounds a frame so a device that never sends a closing flag byte can't
/// grow `frame` without bound, mirroring `hdlc::MAX_FRAME_LEN`.
const MAX_FRAME_LEN: u32 = 8192;

/// Bounds how many times `read_frame` will resync after a `CANCEL`/
/// `SUBSTITUTE` byte before giving up, so a device stuck emitting one of
/// those (line noise, a wedged UART) can't hang it forever — the same
/// failure mode `hdlc::MAX_LEADING_FLAGS` bounds for plain HDLC framing.
const MAX_RESYNCS: u32 = 1024;

/// Bounds how many consecutive flag-padding/`XOFF`/`XON` bytes
/// `read_frame`'s inner loop will skip before giving up. None of those
/// three grow `frame` or advance [`MAX_RESYNCS`]' own counter, so without
/// this bound a peer or noisy UART that never stops emitting some mix of
/// them — without ever sending real frame content or a `CANCEL`/
/// `SUBSTITUTE` byte — would hang this call forever.
const MAX_IDLE_BYTES: u32 = 65536;

/// Reads one ASH frame's stuffed body (flags stripped, `ESCAPE` sequences
/// still packed) off `io`, ready for [`unstuff`]. Honors ASH's own
/// resynchronization signals per UG101: a `CANCEL` or `SUBSTITUTE` byte
/// arriving unescaped discards everything accumulated since the last flag
/// (a substitute byte specifically means the UART itself reported a
/// framing/overrun error on that byte, so the frame it's part of is
/// already doomed to fail its CRC) and resumes scanning for the next
/// frame. A raw `XOFF`/`XON` isn't treated as frame content either — it
/// sets/clears `*flow_paused` instead (see [`AshHost::wait_while_flow_paused`]
/// for what consults it), the actual software-flow-control signal these
/// bytes carry.
pub(crate) fn read_frame<T: Read>(
    io: &mut T,
    flow_paused: &mut bool,
) -> Result<Vec<u8>, SerialDriverError> {
    for _ in 0..MAX_RESYNCS {
        if let Some(frame) = read_frame_attempt(io, flow_paused)? {
            return Ok(frame);
        }
    }
    Err(SerialDriverError::Malformed(
        "too many ASH CANCEL/SUBSTITUTE resyncs".into(),
    ))
}

/// One resync attempt at reading a frame: `Ok(Some(frame))` on success,
/// `Ok(None)` if a `CANCEL`/`SUBSTITUTE` byte means the caller should
/// restart scanning for the next frame.
fn read_frame_attempt<T: Read>(
    io: &mut T,
    flow_paused: &mut bool,
) -> Result<Option<Vec<u8>>, SerialDriverError> {
    let mut frame = Vec::new();
    let mut escaped = false;
    let mut idle_bytes: u32 = 0;
    loop {
        let byte = read_byte(io)?;
        match byte {
            FLAG => {
                if frame.is_empty() {
                    bump_idle_bytes(&mut idle_bytes)?;
                    continue; // inter-frame padding
                }
                return Ok(Some(frame));
            }
            CANCEL | SUBSTITUTE => return Ok(None), // resync: caller restarts
            XOFF => {
                *flow_paused = true;
                bump_idle_bytes(&mut idle_bytes)?;
            }
            XON => {
                *flow_paused = false;
                bump_idle_bytes(&mut idle_bytes)?;
            }
            _ if escaped => {
                push_frame_byte(&mut frame, byte)?;
                escaped = false;
            }
            ESCAPE => {
                frame.push(byte);
                escaped = true;
            }
            _ => push_frame_byte(&mut frame, byte)?,
        }
    }
}

/// Counts one more inter-frame padding byte (`FLAG`/`XOFF`/`XON` seen with
/// no frame content yet), rejecting the read once [`MAX_IDLE_BYTES`] is
/// exceeded.
fn bump_idle_bytes(idle_bytes: &mut u32) -> Result<(), SerialDriverError> {
    *idle_bytes += 1;
    if *idle_bytes > MAX_IDLE_BYTES {
        return Err(SerialDriverError::Malformed(
            "too many ASH flag/XOFF/XON bytes with no frame content".into(),
        ));
    }
    Ok(())
}

/// Appends one byte to `frame`, rejecting it once [`MAX_FRAME_LEN`] is
/// exceeded.
fn push_frame_byte(frame: &mut Vec<u8>, byte: u8) -> Result<(), SerialDriverError> {
    frame.push(byte);
    if frame.len() as u32 > MAX_FRAME_LEN {
        return Err(SerialDriverError::Malformed(
            "ASH frame exceeded maximum length".into(),
        ));
    }
    Ok(())
}

/// A decoded ASH frame. See the module docs for the control-byte layout
/// each variant encodes to/from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// Carries a payload (an EZSP frame, from this crate's caller),
    /// sequenced by `frm_num` and acknowledging the peer's frames up to
    /// (but not including) `ack_num`.
    Data {
        /// This frame's own sequence number, 0-7.
        frm_num: u8,
        /// The next frame number this side expects to receive next —
        /// i.e. acknowledges everything up to `ack_num - 1`.
        ack_num: u8,
        /// Set when resending a frame that wasn't acknowledged in time.
        retransmit: bool,
        /// The (already derandomized, on decode) frame contents.
        payload: Vec<u8>,
    },
    /// Acknowledges every `DATA` frame up to (not including) `ack_num`.
    Ack {
        /// The next frame number expected.
        ack_num: u8,
    },
    /// Rejects the frame numbered `ack_num` (and implicitly requests it be
    /// resent), while still acknowledging everything before it.
    Nak {
        /// The next frame number expected.
        ack_num: u8,
    },
    /// Requests the NCP reset the connection; the reply is [`Frame::RstAck`].
    Rst,
    /// The NCP's reply to [`Frame::Rst`], confirming the link is up and
    /// resetting both sides' sequence numbers to 0.
    RstAck {
        /// The ASH protocol version the NCP implements.
        version: u8,
        /// Why the NCP (re)started (power-on, watchdog, software, ...).
        reset_code: u8,
    },
    /// A fatal protocol error reported by the NCP; the connection is dead
    /// and needs a fresh [`Frame::Rst`] handshake.
    Error {
        /// The ASH protocol version the NCP implements.
        version: u8,
        /// The NCP's reported error code.
        error_code: u8,
    },
}

impl Frame {
    fn control_byte(&self) -> u8 {
        match self {
            Frame::Data {
                frm_num,
                ack_num,
                retransmit,
                ..
            } => ((frm_num & 0x7) << 4) | (u8::from(*retransmit) << 3) | (ack_num & 0x7),
            Frame::Ack { ack_num } => 0x80 | (ack_num & 0x7),
            Frame::Nak { ack_num } => 0xA0 | (ack_num & 0x7),
            Frame::Rst => 0xC0,
            Frame::RstAck { .. } => 0xC1,
            Frame::Error { .. } => 0xC2,
        }
    }

    /// Encodes this frame fully: control byte + (randomized, for `Data`)
    /// data + CRC-16/CCITT-FALSE (over the control byte and that
    /// already-randomized data), byte-stuffed and flag-delimited — ready
    /// to write directly to the wire.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let data: Vec<u8> = match self {
            Frame::Data { payload, .. } => randomize(payload),
            Frame::RstAck {
                version,
                reset_code,
            } => vec![*version, *reset_code],
            Frame::Error {
                version,
                error_code,
            } => vec![*version, *error_code],
            Frame::Ack { .. } | Frame::Nak { .. } | Frame::Rst => Vec::new(),
        };
        let mut body = vec![self.control_byte()];
        body.extend_from_slice(&data);
        body.extend_from_slice(&crc16_ccitt(&body).to_be_bytes());

        let mut out = Vec::with_capacity(body.len() + 4);
        out.push(FLAG);
        out.extend(stuff(&body));
        out.push(FLAG);
        out
    }

    /// Decodes a frame from `stuffed`, the still-stuffed body `read_frame`
    /// returned (flags already stripped).
    pub fn decode(stuffed: &[u8]) -> Result<Frame, SerialDriverError> {
        let (control, data) = decode_header(stuffed)?;
        match control {
            c if c & 0x80 == 0 => Ok(Frame::Data {
                frm_num: (c >> 4) & 0x7,
                retransmit: (c >> 3) & 0x1 == 1,
                ack_num: c & 0x7,
                payload: randomize(&data), // derandomize: same self-inverse XOR stream
            }),
            0xC0 => {
                if !data.is_empty() {
                    return Err(SerialDriverError::Malformed(
                        "unexpected payload on ASH RST frame".into(),
                    ));
                }
                Ok(Frame::Rst)
            }
            0xC1 => {
                let &[version, reset_code] = data.as_slice() else {
                    return Err(SerialDriverError::Malformed(
                        "malformed ASH RSTACK payload".into(),
                    ));
                };
                Ok(Frame::RstAck {
                    version,
                    reset_code,
                })
            }
            0xC2 => {
                let &[version, error_code] = data.as_slice() else {
                    return Err(SerialDriverError::Malformed(
                        "malformed ASH ERROR payload".into(),
                    ));
                };
                Ok(Frame::Error {
                    version,
                    error_code,
                })
            }
            c if c & 0xF0 == 0x80 => {
                if !data.is_empty() {
                    return Err(SerialDriverError::Malformed(
                        "unexpected payload on ASH ACK frame".into(),
                    ));
                }
                Ok(Frame::Ack { ack_num: c & 0x7 })
            }
            c if c & 0xF0 == 0xA0 => {
                if !data.is_empty() {
                    return Err(SerialDriverError::Malformed(
                        "unexpected payload on ASH NAK frame".into(),
                    ));
                }
                Ok(Frame::Nak { ack_num: c & 0x7 })
            }
            other => Err(SerialDriverError::Malformed(format!(
                "unknown ASH control byte {other:#04x}"
            ))),
        }
    }
}

/// Unstuffs `stuffed`, verifies its CRC, and splits the body into its
/// control byte and data (`read_frame` already stripped the flags).
fn decode_header(stuffed: &[u8]) -> Result<(u8, Vec<u8>), SerialDriverError> {
    let body = unstuff(stuffed)?;
    if body.len() < 3 {
        return Err(SerialDriverError::Malformed(
            "ASH frame shorter than control+CRC".into(),
        ));
    }
    let (head, crc_bytes) = body.split_at(body.len() - 2);
    let &[c0, c1] = crc_bytes else {
        unreachable!("body.len() >= 3 checked above, so crc_bytes.len() == 2")
    };
    if crc16_ccitt(head) != u16::from_be_bytes([c0, c1]) {
        return Err(SerialDriverError::Malformed("ASH CRC mismatch".into()));
    }
    let &control = head
        .first()
        .expect("head.len() >= 1, since body.len() >= 3 and crc took 2");
    let data = head
        .get(1..)
        .expect("head.len() >= 1, since body.len() >= 3 and crc took 2")
        .to_vec();
    Ok((control, data))
}

/// Bounds how many retransmission rounds [`AshHost::send_data`]/
/// [`AshHost::send_batch`] attempt before giving up — this driver's own
/// bounded-retry policy (ASH itself doesn't mandate a specific count),
/// chosen so a dead link fails fast rather than hanging forever. A
/// "round" is one NAK- or timeout-triggered resend, whether it covers a
/// single frame (`send_data`, or `send_batch` with a window of 1) or
/// every frame still outstanding (`send_batch`'s Go-Back-N behavior with
/// a wider window).
const MAX_RETRANSMITS: u32 = 3;

/// Bounds how many frames [`AshHost::connect`] will read while waiting for
/// `RSTACK`, so line noise ahead of the real reply can't hang it forever.
const MAX_FRAMES_BEFORE_RSTACK: u32 = 16;

/// The window size [`AshHost::connect`] uses — stop-and-wait, matching
/// this crate's own request/response EZSP usage and what real NCP
/// firmware tolerates in practice (see the module docs). Use
/// [`AshHost::connect_with_window`] for a wider one.
const DEFAULT_WINDOW_SIZE: u8 = 1;

/// The hard ceiling [`AshHost::connect_with_window`] clamps a
/// caller-requested window to. `frmNum`/`ackNum` are 3-bit fields — a
/// mod-8 sequence space (`% 8` throughout this module, e.g.
/// [`AshHost::send_data`]'s `acknowledges_us`) — and [`AshHost::send_batch`]'s
/// window is a plain FIFO of `(frm_num, payload)` pairs keyed by that
/// field. Once more than 8 frames can be genuinely outstanding at once,
/// the same wire-level `frmNum` would have to be reused by a second,
/// different frame before the first's ever acknowledged, and a peer's
/// single cumulative `ack_num` can no longer tell "nothing new
/// acknowledged yet" from "everything but the newest, coincidentally
/// same-numbered frame is" — an ambiguity in what's representable on the
/// wire itself, not merely a bookkeeping detail this driver could paper
/// over. A window at exactly the sequence space's size (8) stays
/// unambiguous: `send_batch`'s FIFO never holds more than `window_size`
/// entries at once, so at most 8 (all-distinct) `frmNum` values are ever
/// outstanding together.
const MAX_WINDOW_SIZE: u8 = 7;

/// Bounds how many read attempts [`AshHost::wait_while_flow_paused`]
/// makes waiting for an `XON` to clear a prior `XOFF`, so a peer that
/// pauses flow control and never resumes it can't hang a send forever —
/// the same bounded-wait philosophy as `MAX_RESYNCS`/`MAX_RETRANSMITS`.
const MAX_XOFF_WAITS: u32 = 64;

/// Bounds how many frames [`AshHost::receive_data`] will skip that aren't
/// the `DATA` frame it's waiting for (a stray `ACK`/`NAK`), and how many
/// consecutive rounds of [`AshHost::send_batch`]'s read loop can pass with
/// no acknowledgment progress (an `RST`/`RSTACK`/`ERROR` frame, or an
/// `ACK`/`DATA` whose `ack_num` doesn't advance the window). Without this,
/// a peer that never sends the frame kind actually being waited for could
/// keep either call reading forever instead of ever reaching
/// `MAX_RETRANSMITS` — the same bounded-skip idiom as
/// `spinel::MAX_UNRELATED_FRAMES`/`ezsp::MAX_UNRELATED_FRAMES`. Genuine
/// progress in `send_batch` (the window actually shrinking) resets its own
/// counter, so this doesn't cap how many payloads one `send_batch` call
/// can carry.
const MAX_STRAY_FRAMES: u32 = 64;

/// A real ASH host-side connection over any `Read + Write` UART-like
/// transport: the `RST`/`RSTACK` reset handshake, then either
/// [`AshHost::send_data`]/[`AshHost::receive_data`] (stop-and-wait) or
/// [`AshHost::send_batch`] (ASH's real sliding window) for the reliable
/// send path, resending on `NAK` or timeout either way. See the module
/// docs for what's in scope.
pub struct AshHost<T> {
    io: T,
    next_frm_num: u8,
    expected_frm_num: u8,
    /// A `DATA` frame was sent and not acknowledged. Once a send has failed
    /// with this set, nobody knows whether the NCP has the frame. Its number
    /// can't be used for another payload then: the NCP would acknowledge that
    /// one as a repetition and drop it. Only a reset of the link helps.
    unacknowledged: bool,
    window_size: u8,
    /// Set by an `XOFF` byte, cleared by `XON` — see
    /// [`AshHost::wait_while_flow_paused`].
    flow_paused: bool,
    /// Frames read off the wire that weren't consumed by whatever call
    /// read them at the time — a peer `DATA` frame read while waiting for
    /// an ACK (its `ack_num` piggybacked the acknowledgment, per ASH), or
    /// anything read while blocked in `wait_while_flow_paused`. Drained
    /// (in order) by [`AshHost::receive_data`] before it ever reads a
    /// fresh frame off the wire, so nothing seen along the way is lost.
    pending_frames: VecDeque<Frame>,
}

/// Most frames [`AshHost`] keeps for later. An NCP that sends `DATA` faster
/// than the caller asks for it would otherwise use up all memory.
const MAX_PENDING_FRAMES: usize = 256;

impl<T: Read + Write> AshHost<T> {
    /// [`AshHost::connect_with_window`] with `DEFAULT_WINDOW_SIZE` (1 — stop-and-wait).
    pub fn connect(io: T) -> Result<Self, SerialDriverError> {
        Self::connect_with_window(io, DEFAULT_WINDOW_SIZE)
    }

    /// Performs the `RST`/`RSTACK` handshake over `io`, establishing a
    /// fresh ASH connection with both sides' sequence numbers at 0 and
    /// [`AshHost::send_batch`] willing to pipeline up to `window_size`
    /// frames at once (UG101's "txK" parameter) — 1 is always safe
    /// (equivalent to [`AshHost::send_data`]'s own stop-and-wait); a
    /// wider window is a real ASH capability, but whether a given NCP's
    /// firmware actually tolerates one is outside what this driver can
    /// know (see the module docs). Per UG101, `RST` is preceded by a
    /// `CANCEL` byte to flush any link startup noise the NCP might
    /// otherwise try to interpret as a frame.
    pub fn connect_with_window(mut io: T, window_size: u8) -> Result<Self, SerialDriverError> {
        io.write_all(&[CANCEL]).map_err(map_io_err)?;
        io.write_all(&Frame::Rst.encode()).map_err(map_io_err)?;
        io.flush().map_err(map_io_err)?;

        let mut flow_paused = false;
        for _ in 0..MAX_FRAMES_BEFORE_RSTACK {
            let raw = read_frame(&mut io, &mut flow_paused)?;
            if let Ok(Frame::RstAck { .. }) = Frame::decode(&raw) {
                return Ok(Self {
                    io,
                    next_frm_num: 0,
                    expected_frm_num: 0,
                    unacknowledged: false,
                    window_size: window_size.clamp(1, MAX_WINDOW_SIZE),
                    flow_paused,
                    pending_frames: VecDeque::new(),
                });
            }
            // Noise ahead of RSTACK is discarded, not fatal.
        }
        Err(SerialDriverError::Timeout)
    }

    /// Reads a frame while a `DATA` frame of ours is waiting for its `ACK`.
    /// `None` means that one arrived damaged. As UG101 has it, a `NAK` asks for
    /// it again; if it was the `ACK`, resending our own frame does.
    fn read_reply_frame(&mut self) -> Result<Option<Frame>, SerialDriverError> {
        let raw = read_frame(&mut self.io, &mut self.flow_paused)?;
        match Frame::decode(&raw) {
            Ok(frame) => Ok(Some(frame)),
            Err(_) => {
                self.write_frame(&Frame::Nak {
                    ack_num: self.expected_frm_num,
                })?;
                Ok(None)
            }
        }
    }

    fn check_link(&self) -> Result<(), SerialDriverError> {
        if self.unacknowledged {
            return Err(SerialDriverError::CommandFailed(
                "an earlier ASH frame was never acknowledged; the link must be reconnected".into(),
            ));
        }
        Ok(())
    }

    fn check_pending_capacity(&self) -> Result<(), SerialDriverError> {
        if self.pending_frames.len() >= MAX_PENDING_FRAMES {
            return Err(SerialDriverError::Malformed(
                "too many unread ASH frames; receive_data must be called more often".into(),
            ));
        }
        Ok(())
    }

    fn stash_frame(&mut self, frame: Frame) -> Result<(), SerialDriverError> {
        self.check_pending_capacity()?;
        self.pending_frames.push_back(frame);
        Ok(())
    }

    /// Writes `frame` as-is, no flow-control check — used for `ACK`/`NAK`
    /// replies (small, link-control traffic XOFF isn't meant to gate,
    /// and gating it here risks a deadlock: blocking our own `ACK` on the
    /// peer's `XON` when the peer might itself be waiting on that `ACK`
    /// before it does anything else) and the `RST`/`RSTACK` handshake.
    /// [`AshHost::write_data_frame`] is the flow-control-respecting
    /// counterpart for actual `DATA` sends.
    fn write_frame(&mut self, frame: &Frame) -> Result<(), SerialDriverError> {
        self.io.write_all(&frame.encode()).map_err(map_io_err)?;
        self.io.flush().map_err(map_io_err)
    }

    /// [`AshHost::write_frame`], but waits out a prior `XOFF` first —
    /// software flow control (UG101) governs bulk `DATA` transmission,
    /// which this gates; control frames don't go through here (see
    /// [`AshHost::write_frame`]'s doc comment for why).
    fn write_data_frame(&mut self, frame: &Frame) -> Result<(), SerialDriverError> {
        self.wait_while_flow_paused()?;
        self.unacknowledged = true;
        self.write_frame(frame)
    }

    /// Blocks — by reading, since that's the only way an `XON` can arrive
    /// — while `self.flow_paused` is set by a prior `XOFF` byte. Real
    /// NCPs essentially never exercise this in practice (even the
    /// `zigpy/bellows` reference implementation recognizes `XON`/`XOFF`
    /// but explicitly doesn't act on them), but this driver does, rather
    /// than silently dropping the signal the way it used to. Anything
    /// read while waiting is stashed in `pending_frames`, not lost.
    fn wait_while_flow_paused(&mut self) -> Result<(), SerialDriverError> {
        for _ in 0..MAX_XOFF_WAITS {
            if !self.flow_paused {
                return Ok(());
            }
            match self.read_reply_frame() {
                Ok(Some(frame)) => self.stash_frame(frame)?,
                Ok(None) => {}
                Err(SerialDriverError::Timeout) => {} // still paused (or not); keep checking
                Err(e) => return Err(e),
            }
        }
        Err(SerialDriverError::Timeout)
    }

    /// Reliably sends `payload` as one ASH `DATA` frame: waits for an
    /// acknowledging `ACK` (or a peer `DATA` frame whose `ack_num`
    /// piggybacks the same acknowledgment), resending with the
    /// retransmit flag set on `NAK`, a damaged reply or a read timeout, up to
    /// `MAX_RETRANSMITS` times. Always stop-and-wait, regardless of
    /// `window_size` — use [`AshHost::send_batch`] to actually pipeline.
    ///
    /// If the frame is never acknowledged, this and every later send fails:
    /// connect again to reset the link.
    pub fn send_data(&mut self, payload: &[u8]) -> Result<(), SerialDriverError> {
        self.check_link()?;
        // Each call can add only a few (see `MAX_STRAY_FRAMES`).
        self.check_pending_capacity()?;
        let frm_num = self.next_frm_num;
        let acknowledges_us = (frm_num + 1) % 8;
        let mut retransmit = false;

        for _ in 0..=MAX_RETRANSMITS {
            self.write_data_frame(&Frame::Data {
                frm_num,
                ack_num: self.expected_frm_num,
                retransmit,
                payload: payload.to_vec(),
            })?;

            let mut initial_pending = std::mem::take(&mut self.pending_frames);
            let mut stray = 0u32;
            loop {
                let next_frame = if let Some(frame) = initial_pending.pop_front() {
                    Ok(Some(frame))
                } else {
                    self.read_reply_frame()
                };
                match next_frame {
                    Ok(Some(Frame::Ack { ack_num } | Frame::Nak { ack_num }))
                        if ack_num == acknowledges_us =>
                    {
                        self.pending_frames.extend(initial_pending);
                        self.next_frm_num = acknowledges_us;
                        self.unacknowledged = false;
                        return Ok(());
                    }
                    Ok(Some(data @ Frame::Data { ack_num, .. })) if ack_num == acknowledges_us => {
                        self.pending_frames.push_back(data);
                        self.pending_frames.extend(initial_pending);
                        self.next_frm_num = acknowledges_us;
                        self.unacknowledged = false;
                        return Ok(());
                    }
                    Ok(Some(data @ Frame::Data { .. })) => {
                        self.pending_frames.push_back(data);
                        stray += 1;
                        if stray > MAX_STRAY_FRAMES {
                            self.pending_frames.extend(initial_pending);
                            return Err(SerialDriverError::Malformed(
                                "too many unsolicited ASH DATA frames while awaiting ACK".into(),
                            ));
                        }
                    }
                    Ok(Some(Frame::Error {
                        version,
                        error_code,
                    })) => {
                        self.pending_frames.extend(initial_pending);
                        return Err(SerialDriverError::CommandFailed(format!(
                            "ASH NCP error v{version} code {error_code:#04x}"
                        )));
                    }
                    Ok(_) | Err(SerialDriverError::Timeout) => {
                        self.pending_frames.extend(initial_pending);
                        retransmit = true;
                        break;
                    }
                    Err(e) => {
                        self.pending_frames.extend(initial_pending);
                        return Err(e);
                    }
                }
            }
        }
        Err(SerialDriverError::Timeout)
    }

    /// Reliably sends every payload in `payloads`, pipelining up to
    /// `window_size` (see [`AshHost::connect_with_window`]) `DATA` frames
    /// in flight at once. Fails for good like [`AshHost::send_data`].
    pub fn send_batch(&mut self, payloads: &[&[u8]]) -> Result<(), SerialDriverError> {
        self.check_link()?;
        let mut to_send: VecDeque<Vec<u8>> = payloads.iter().map(|p| p.to_vec()).collect();
        let mut window: VecDeque<(u8, Vec<u8>)> = VecDeque::new();
        let mut rounds = 0u32;
        let mut stray_frames = 0u32;

        loop {
            while window.len() < usize::from(self.window_size) {
                let Some(payload) = to_send.pop_front() else {
                    break;
                };
                let frm_num = self.next_frm_num;
                self.write_data_frame(&Frame::Data {
                    frm_num,
                    ack_num: self.expected_frm_num,
                    retransmit: false,
                    payload: payload.clone(),
                })?;
                self.next_frm_num = (frm_num + 1) % 8;
                window.push_back((frm_num, payload));
            }

            if window.is_empty() {
                return Ok(()); // everything sent and acknowledged
            }

            let window_len_before_read = window.len();
            let reply = match self.read_reply_frame() {
                Err(SerialDriverError::Timeout) => None,
                reply => reply?,
            };
            if let Some(
                Frame::Ack { ack_num } | Frame::Nak { ack_num } | Frame::Data { ack_num, .. },
            ) = reply
            {
                apply_cumulative_ack(&mut window, ack_num);
                self.unacknowledged = !window.is_empty();
            }
            match reply {
                Some(data @ Frame::Data { .. }) => self.stash_frame(data)?,
                None | Some(Frame::Nak { .. }) => {
                    rounds += 1;
                    if rounds > MAX_RETRANSMITS {
                        return Err(SerialDriverError::Timeout);
                    }
                    self.resend_window(&mut window)?;
                }
                Some(Frame::Error {
                    version,
                    error_code,
                }) => {
                    return Err(SerialDriverError::CommandFailed(format!(
                        "ASH NCP error v{version} code {error_code:#04x}"
                    )));
                }
                Some(_) => {}
            }

            if window.len() < window_len_before_read {
                stray_frames = 0;
            } else {
                stray_frames += 1;
                if stray_frames > MAX_STRAY_FRAMES {
                    return Err(SerialDriverError::Malformed(
                        "too many ASH frames without acknowledgment progress in send_batch".into(),
                    ));
                }
            }
        }
    }

    /// Go-Back-N: resends every frame still in `window`, in order, with
    /// the retransmit flag set — [`AshHost::send_batch`]'s reaction to a
    /// `NAK`, damaged reply or timeout.
    fn resend_window(
        &mut self,
        window: &mut VecDeque<(u8, Vec<u8>)>,
    ) -> Result<(), SerialDriverError> {
        for (frm_num, payload) in window.iter() {
            self.write_data_frame(&Frame::Data {
                frm_num: *frm_num,
                ack_num: self.expected_frm_num,
                retransmit: true,
                payload: payload.clone(),
            })?;
        }
        Ok(())
    }

    /// Reliably receives one ASH `DATA` frame's payload: accepts it and
    /// sends the matching `ACK` if its `frm_num` is the next one expected,
    /// or sends a `NAK` (requesting the still-expected frame) and keeps
    /// waiting otherwise. A frame that the peer resent because our previous
    /// `ACK` was lost is only acknowledged again. A damaged frame is asked for
    /// again too, and reported if it doesn't come.
    pub fn receive_data(&mut self) -> Result<Vec<u8>, SerialDriverError> {
        let mut damaged = None;
        for _ in 0..MAX_STRAY_FRAMES {
            let frame = match self.pending_frames.pop_front() {
                Some(frame) => frame,
                None => {
                    let raw = match read_frame(&mut self.io, &mut self.flow_paused) {
                        Err(SerialDriverError::Timeout) => {
                            return Err(damaged.unwrap_or(SerialDriverError::Timeout));
                        }
                        raw => raw?,
                    };
                    match Frame::decode(&raw) {
                        Ok(frame) => frame,
                        Err(e) => {
                            damaged = Some(e);
                            self.write_frame(&Frame::Nak {
                                ack_num: self.expected_frm_num,
                            })?;
                            continue;
                        }
                    }
                }
            };
            let Frame::Data {
                frm_num,
                retransmit,
                payload,
                ..
            } = frame
            else {
                continue; // a stray ACK/NAK isn't a response payload
            };
            if frm_num == self.expected_frm_num {
                self.expected_frm_num = (self.expected_frm_num + 1) % 8;
                self.write_frame(&Frame::Ack {
                    ack_num: self.expected_frm_num,
                })?;
                return Ok(payload);
            }
            if retransmit {
                self.write_frame(&Frame::Ack {
                    ack_num: self.expected_frm_num,
                })?;
                continue;
            }
            self.write_frame(&Frame::Nak {
                ack_num: self.expected_frm_num,
            })?;
        }
        Err(SerialDriverError::Malformed(
            "too many unrelated ASH frames while waiting for DATA".into(),
        ))
    }
}

/// [`AshHost::send_batch`]'s cumulative-ack application: pops every
/// entry from the front of `window` up to (not including) one numbered
/// `ack_num` — ASH's `ack_num` always means "everything before this is
/// acknowledged" (RFC-style cumulative ack, not a per-frame selective
/// one), so a single `ack_num` can release several pipelined frames at
/// once. `window`'s entries are always in the sequence they were sent,
/// so the first one that doesn't match `ack_num` (or an empty `window`)
/// is where to stop; an `ack_num` matching nothing in `window` means
/// everything currently outstanding has been acknowledged, so the whole
/// window is drained.
fn apply_cumulative_ack(window: &mut VecDeque<(u8, Vec<u8>)>, ack_num: u8) {
    let Some(&(oldest, _)) = window.front() else {
        return;
    };
    let advance = usize::from(ack_num.wrapping_sub(oldest) & 0x7);
    if advance == 0 || advance > window.len() {
        return;
    }
    for _ in 0..advance {
        window.pop_front();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serial_transport::mock::MockTransport;

    /// An NCP as UG101 describes it. The replies whose numbers are in `damaged`
    /// (counting from the first `ACK`) arrive with a wrong CRC.
    struct Ncp {
        received: Vec<u8>,
        replies: VecDeque<u8>,
        expected: u8,
        accepted: Vec<Vec<u8>>,
        reply_count: usize,
        damaged: std::ops::Range<usize>,
    }

    impl Ncp {
        fn new(damaged: std::ops::Range<usize>) -> Self {
            Self {
                received: Vec::new(),
                replies: VecDeque::new(),
                expected: 0,
                accepted: Vec::new(),
                reply_count: 0,
                damaged,
            }
        }
    }

    impl Read for Ncp {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            match (self.replies.pop_front(), buf.first_mut()) {
                (Some(byte), Some(slot)) => {
                    *slot = byte;
                    Ok(1)
                }
                _ => Err(std::io::ErrorKind::TimedOut.into()),
            }
        }
    }

    impl Write for Ncp {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.received.extend(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            let received = std::mem::take(&mut self.received);
            for raw in received.split(|&b| b == FLAG || b == CANCEL) {
                if raw.is_empty() {
                    continue;
                }
                let (frm_num, retransmit, payload) = match Frame::decode(raw).unwrap() {
                    Frame::Rst => {
                        self.replies.extend(rstack_bytes());
                        continue;
                    }
                    Frame::Data {
                        frm_num,
                        retransmit,
                        payload,
                        ..
                    } => (frm_num, retransmit, payload),
                    _ => continue,
                };
                let in_sequence = frm_num == self.expected;
                if in_sequence {
                    self.expected = (self.expected + 1) % 8;
                    self.accepted.push(payload);
                }
                let ack_num = self.expected;
                let reply = if in_sequence || retransmit {
                    Frame::Ack { ack_num }
                } else {
                    Frame::Nak { ack_num }
                };
                let mut bytes = reply.encode();
                if self.damaged.contains(&self.reply_count) {
                    // The CRC's last byte, just before the closing flag.
                    let last = bytes.len() - 2;
                    if let Some(byte) = bytes.get_mut(last) {
                        *byte ^= 1;
                    }
                }
                self.reply_count += 1;
                self.replies.extend(bytes);
            }
            Ok(())
        }
    }

    #[test]
    fn a_damaged_ack_loses_no_payload() {
        let payloads: [&[u8]; 3] = [b"one", b"two", b"three"];
        for damaged in [0..1, 1..2, 0..2, 2..5] {
            let mut host = AshHost::connect(Ncp::new(damaged.clone())).unwrap();
            for payload in payloads {
                host.send_data(payload).unwrap();
            }
            assert_eq!(host.io.accepted, payloads, "send_data, {damaged:?}");

            for window in [1, 3] {
                let ncp = Ncp::new(damaged.clone());
                let mut host = AshHost::connect_with_window(ncp, window).unwrap();
                host.send_batch(&payloads).unwrap();
                assert_eq!(host.io.accepted, payloads, "window {window}, {damaged:?}");
            }
        }
    }

    #[test]
    fn a_frame_number_is_not_reused_after_a_failed_send() {
        type Send = fn(&mut AshHost<Ncp>, &[u8]) -> Result<(), SerialDriverError>;
        let sends: [Send; 2] = [|h, p| h.send_data(p), |h, p| h.send_batch(&[p])];
        for send in sends {
            // The NCP has the frame, but none of its ACKs gets through.
            let mut host = AshHost::connect(Ncp::new(0..4)).unwrap();
            assert!(send(&mut host, b"one").is_err());
            assert!(matches!(
                send(&mut host, b"two"),
                Err(SerialDriverError::CommandFailed(msg)) if msg.contains("reconnected")
            ));
            assert_eq!(host.io.accepted, [b"one"]);
        }
    }

    #[test]
    fn a_nak_that_acknowledges_the_frame_ends_the_send() {
        let mut inbound = rstack_bytes();
        inbound.extend(Frame::Nak { ack_num: 1 }.encode());
        let mut transport = MockTransport::new(&inbound);
        let mut host = AshHost::connect(&mut transport).unwrap();
        host.send_data(&[1]).unwrap();
        assert_eq!(host.next_frm_num, 1);
    }

    #[test]
    fn receive_data_asks_for_a_damaged_frame_again() {
        let data = |frm_num, retransmit| {
            Frame::Data {
                frm_num,
                ack_num: 0,
                retransmit,
                payload: vec![frm_num],
            }
            .encode()
        };
        let mut inbound = rstack_bytes();
        let mut damaged = data(0, false);
        if let Some(byte) = damaged.get_mut(1) {
            *byte ^= 0xFF;
        }
        inbound.extend(damaged);
        inbound.extend(data(0, true));
        inbound.extend(data(0, true)); // our ACK was lost
        inbound.extend(data(1, false));
        let mut transport = MockTransport::new(&inbound);
        let before = 1 + Frame::Rst.encode().len();
        let mut host = AshHost::connect(&mut transport).unwrap();
        assert_eq!(host.receive_data().unwrap(), [0]);
        assert_eq!(host.receive_data().unwrap(), [1]);
        assert_eq!(
            decode_all_frames(transport.outbound.get(before..).unwrap()),
            [
                Frame::Nak { ack_num: 0 },
                Frame::Ack { ack_num: 1 },
                Frame::Ack { ack_num: 1 },
                Frame::Ack { ack_num: 2 },
            ]
        );
    }

    #[test]
    fn data_control_byte_matches_ug101_layout() {
        let frame = Frame::Data {
            frm_num: 5,
            ack_num: 3,
            retransmit: true,
            payload: vec![],
        };
        // 0 101 1 011 = 0x5B: frmNum=5, reTx=1, ackNum=3.
        assert_eq!(frame.control_byte(), 0x5B);
    }

    #[test]
    fn ack_and_nak_control_bytes_match_ug101_layout() {
        assert_eq!(Frame::Ack { ack_num: 5 }.control_byte(), 0x85);
        assert_eq!(Frame::Nak { ack_num: 5 }.control_byte(), 0xA5);
    }

    #[test]
    fn fixed_control_bytes() {
        assert_eq!(Frame::Rst.control_byte(), 0xC0);
        assert_eq!(
            Frame::RstAck {
                version: 2,
                reset_code: 0
            }
            .control_byte(),
            0xC1
        );
        assert_eq!(
            Frame::Error {
                version: 2,
                error_code: 0x51
            }
            .control_byte(),
            0xC2
        );
    }

    #[test]
    fn randomize_first_bytes_match_the_known_ash_keystream() {
        // rand: 0x42 (even)->0x21 (odd)->(0x21>>1)^0xB8=0xA8 (even)->0xA8>>1=0x54
        let zeros = [0u8; 4];
        let keystream = randomize(&zeros);
        assert_eq!(keystream, vec![0x42, 0x21, 0xA8, 0x54]);
    }

    #[test]
    fn randomize_is_self_inverse() {
        let data = b"EZSP payload bytes, arbitrary length here".to_vec();
        let scrambled = randomize(&data);
        assert_ne!(scrambled, data);
        assert_eq!(randomize(&scrambled), data);
    }

    #[test]
    fn stuff_unstuff_round_trips_all_six_reserved_bytes() {
        let payload = vec![FLAG, ESCAPE, XON, XOFF, SUBSTITUTE, CANCEL, 0x00, 0xFF];
        let stuffed = stuff(&payload);
        assert!(stuffed.iter().all(|&b| !is_reserved(b) || b == ESCAPE));
        assert_eq!(unstuff(&stuffed).unwrap(), payload);
    }

    #[test]
    fn data_frame_round_trips_through_encode_decode() {
        let frame = Frame::Data {
            frm_num: 2,
            ack_num: 1,
            retransmit: false,
            payload: vec![0x00, 0x00, 0x00, 8, 2, 0x89],
        };
        let encoded = frame.encode();
        assert_eq!(encoded.first(), Some(&FLAG));
        assert_eq!(encoded.last(), Some(&FLAG));

        let stuffed_body = encoded
            .get(1..encoded.len() - 1)
            .expect("encode() always wraps in leading/trailing flags");
        assert_eq!(Frame::decode(stuffed_body).unwrap(), frame);
    }

    #[test]
    fn rst_rstack_and_error_round_trip() {
        let rst_encoded = Frame::Rst.encode();
        let rst_body = rst_encoded
            .get(1..rst_encoded.len() - 1)
            .expect("encode() always wraps in leading/trailing flags");
        assert_eq!(Frame::decode(rst_body).unwrap(), Frame::Rst);

        let rstack = Frame::RstAck {
            version: 2,
            reset_code: 11,
        };
        let encoded = rstack.encode();
        let body = encoded
            .get(1..encoded.len() - 1)
            .expect("encode() always wraps in leading/trailing flags");
        assert_eq!(Frame::decode(body).unwrap(), rstack);

        let error = Frame::Error {
            version: 2,
            error_code: 0x51,
        };
        let encoded = error.encode();
        let body = encoded
            .get(1..encoded.len() - 1)
            .expect("encode() always wraps in leading/trailing flags");
        assert_eq!(Frame::decode(body).unwrap(), error);
    }

    #[test]
    fn decode_rejects_a_corrupted_crc() {
        let mut encoded = Frame::Ack { ack_num: 0 }.encode();
        let last = encoded.len() - 2;
        if let Some(byte) = encoded.get_mut(last) {
            *byte ^= 0xFF; // flip a CRC bit, inside the flags
        }
        let body = encoded
            .get(1..encoded.len() - 1)
            .expect("encode() always wraps in leading/trailing flags");
        assert!(matches!(
            Frame::decode(body),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn read_frame_skips_a_cancel_byte_and_resyncs_on_the_next_frame() {
        let mut stream = vec![CANCEL];
        stream.extend(Frame::Ack { ack_num: 3 }.encode());
        let mut cursor = std::io::Cursor::new(stream);
        let mut flow_paused = false;

        let raw = read_frame(&mut cursor, &mut flow_paused).unwrap();
        assert_eq!(Frame::decode(&raw).unwrap(), Frame::Ack { ack_num: 3 });
    }

    #[test]
    fn read_frame_skips_a_substitute_byte_and_resyncs() {
        let mut stream = vec![FLAG, 0x01, 0x02, SUBSTITUTE]; // a garbled partial frame
        stream.extend(Frame::Ack { ack_num: 1 }.encode());
        let mut cursor = std::io::Cursor::new(stream);
        let mut flow_paused = false;

        let raw = read_frame(&mut cursor, &mut flow_paused).unwrap();
        assert_eq!(Frame::decode(&raw).unwrap(), Frame::Ack { ack_num: 1 });
    }

    #[test]
    fn read_frame_gives_up_after_too_many_resyncs_instead_of_hanging_forever() {
        let stream = vec![CANCEL; MAX_RESYNCS as usize + 1];
        let mut cursor = std::io::Cursor::new(stream);
        let mut flow_paused = false;

        assert!(matches!(
            read_frame(&mut cursor, &mut flow_paused),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn read_frame_rejects_endless_flag_padding_instead_of_hanging_forever() {
        let stream = vec![FLAG; MAX_IDLE_BYTES as usize + 1];
        let mut cursor = std::io::Cursor::new(stream);
        let mut flow_paused = false;

        assert!(matches!(
            read_frame(&mut cursor, &mut flow_paused),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn read_frame_rejects_an_endless_xoff_xon_flood_instead_of_hanging_forever() {
        let stream: Vec<u8> = [XOFF, XON]
            .into_iter()
            .cycle()
            .take(MAX_IDLE_BYTES as usize + 1)
            .collect();
        let mut cursor = std::io::Cursor::new(stream);
        let mut flow_paused = false;

        assert!(matches!(
            read_frame(&mut cursor, &mut flow_paused),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn read_frame_sets_flow_paused_on_xoff_and_clears_it_on_xon() {
        let mut stream = vec![XOFF];
        stream.extend(Frame::Ack { ack_num: 0 }.encode());
        let mut cursor = std::io::Cursor::new(stream);
        let mut flow_paused = false;

        read_frame(&mut cursor, &mut flow_paused).unwrap();
        assert!(flow_paused);

        let mut stream = vec![XON];
        stream.extend(Frame::Ack { ack_num: 0 }.encode());
        let mut cursor = std::io::Cursor::new(stream);
        read_frame(&mut cursor, &mut flow_paused).unwrap();
        assert!(!flow_paused);
    }

    fn rstack_bytes() -> Vec<u8> {
        Frame::RstAck {
            version: 2,
            reset_code: 2,
        }
        .encode()
    }

    #[test]
    fn connect_performs_the_rst_rstack_handshake() {
        let transport = MockTransport::new(&rstack_bytes());
        let host = AshHost::connect(transport).unwrap();
        assert_eq!(host.next_frm_num, 0);
        assert_eq!(host.expected_frm_num, 0);
    }

    #[test]
    fn connect_with_window_clamps_a_caller_requested_window_to_the_ash_sequence_space() {
        // frmNum/ackNum are 3-bit (mod-8) fields: a window of 9 or more
        // would let `send_batch` hold two genuinely different
        // outstanding frames sharing the same wire-level frmNum, which a
        // peer's single cumulative ack_num field can't disambiguate.
        let mut transport = MockTransport::new(&rstack_bytes());
        let host = AshHost::connect_with_window(&mut transport, 200).unwrap();
        assert_eq!(host.window_size, MAX_WINDOW_SIZE);
    }

    #[test]
    fn connect_sends_a_cancel_byte_before_the_rst_frame() {
        let mut transport = MockTransport::new(&rstack_bytes());
        AshHost::connect(&mut transport).unwrap();
        assert_eq!(transport.outbound.first(), Some(&CANCEL));
        // What follows the CANCEL byte is a flag-delimited RST frame.
        assert_eq!(transport.outbound.get(1), Some(&FLAG));
    }

    #[test]
    fn send_data_succeeds_on_a_plain_ack() {
        // Queued up front: connect() borrows transport for host's lifetime.
        let mut inbound = rstack_bytes();
        inbound.extend(Frame::Ack { ack_num: 1 }.encode());
        let mut transport = MockTransport::new(&inbound);
        let mut host = AshHost::connect(&mut transport).unwrap();

        host.send_data(&[1, 2, 3]).unwrap();
        assert_eq!(host.next_frm_num, 1);
    }

    #[test]
    fn send_data_retransmits_after_a_nak() {
        let mut inbound = rstack_bytes();
        inbound.extend(Frame::Nak { ack_num: 0 }.encode());
        inbound.extend(Frame::Ack { ack_num: 1 }.encode());
        let mut transport = MockTransport::new(&inbound);
        // connect() writes exactly 1 CANCEL byte + 1 flag-delimited RST
        // frame; computed rather than read back, since host borrows
        // transport below.
        let before_send = 1 + Frame::Rst.encode().len();
        let mut host = AshHost::connect(&mut transport).unwrap();

        host.send_data(&[9, 9, 9]).unwrap();
        assert_eq!(host.next_frm_num, 1);

        // original (retransmit unset), then the NAK'd resend (set).
        let mut cursor =
            std::io::Cursor::new(transport.outbound.get(before_send..).unwrap().to_vec());
        let mut flow_paused = false;
        let first = Frame::decode(&read_frame(&mut cursor, &mut flow_paused).unwrap()).unwrap();
        let second = Frame::decode(&read_frame(&mut cursor, &mut flow_paused).unwrap()).unwrap();
        assert!(matches!(
            first,
            Frame::Data {
                retransmit: false,
                ..
            }
        ));
        assert!(matches!(
            second,
            Frame::Data {
                retransmit: true,
                ..
            }
        ));
    }

    #[test]
    fn send_data_gives_up_after_max_retransmits_with_no_response() {
        let mut transport = MockTransport::new(&rstack_bytes());
        let mut host = AshHost::connect(&mut transport).unwrap();
        // No ACK/NAK ever arrives: every attempt times out on empty input.
        assert!(matches!(
            host.send_data(&[1]),
            Err(SerialDriverError::Timeout)
        ));
    }

    /// Decodes every flag-delimited frame in `bytes` (raw outbound wire
    /// bytes, as `MockTransport::outbound` collects them).
    fn decode_all_frames(bytes: &[u8]) -> Vec<Frame> {
        let mut cursor = std::io::Cursor::new(bytes.to_vec());
        let mut flow_paused = false;
        let mut frames = Vec::new();
        while let Ok(raw) = read_frame(&mut cursor, &mut flow_paused) {
            frames.push(Frame::decode(&raw).unwrap());
        }
        frames
    }

    #[test]
    fn send_batch_pipelines_and_a_cumulative_ack_frees_window_capacity() {
        // window_size=2, 3 payloads: 3rd can't send until the first
        // cumulative ACK frees a slot. Only 2 ACKs are queued — a
        // regression to stop-and-wait would time out reading a 3rd.
        let mut inbound = rstack_bytes();
        inbound.extend(Frame::Ack { ack_num: 1 }.encode()); // acks frm 0 only
        inbound.extend(Frame::Ack { ack_num: 3 }.encode()); // acks frm 1 and 2
        let mut transport = MockTransport::new(&inbound);
        let before_send = 1 + Frame::Rst.encode().len();
        let mut host = AshHost::connect_with_window(&mut transport, 2).unwrap();

        host.send_batch(&[&[0xA0], &[0xA1], &[0xA2]]).unwrap();

        let sent = decode_all_frames(transport.outbound.get(before_send..).unwrap());
        assert_eq!(sent.len(), 3);
        for (i, frame) in sent.iter().enumerate() {
            assert_eq!(
                *frame,
                Frame::Data {
                    frm_num: i as u8,
                    ack_num: 0,
                    retransmit: false,
                    payload: vec![0xA0 + i as u8],
                }
            );
        }
    }

    #[test]
    fn send_batch_go_back_n_resends_the_whole_window_on_a_nak() {
        let mut inbound = rstack_bytes();
        inbound.extend(Frame::Nak { ack_num: 0 }.encode()); // rejects everything outstanding
        inbound.extend(Frame::Ack { ack_num: 2 }.encode()); // then both resends succeed
        let mut transport = MockTransport::new(&inbound);
        let before_send = 1 + Frame::Rst.encode().len();
        let mut host = AshHost::connect_with_window(&mut transport, 2).unwrap();

        host.send_batch(&[&[0xB0], &[0xB1]]).unwrap();

        let sent = decode_all_frames(transport.outbound.get(before_send..).unwrap());
        assert_eq!(sent.len(), 4); // 2 originals + 2 Go-Back-N resends
        assert!(matches!(
            sent.first(),
            Some(Frame::Data {
                frm_num: 0,
                retransmit: false,
                ..
            })
        ));
        assert!(matches!(
            sent.get(1),
            Some(Frame::Data {
                frm_num: 1,
                retransmit: false,
                ..
            })
        ));
        assert!(matches!(
            sent.get(2),
            Some(Frame::Data {
                frm_num: 0,
                retransmit: true,
                ..
            })
        ));
        assert!(matches!(
            sent.get(3),
            Some(Frame::Data {
                frm_num: 1,
                retransmit: true,
                ..
            })
        ));
    }

    #[test]
    fn send_batch_gives_up_after_max_retransmits_with_no_response() {
        let mut transport = MockTransport::new(&rstack_bytes());
        let mut host = AshHost::connect_with_window(&mut transport, 3).unwrap();
        assert!(matches!(
            host.send_batch(&[&[1], &[2]]),
            Err(SerialDriverError::Timeout)
        ));
    }

    #[test]
    fn send_batch_gives_up_after_too_many_frames_without_ack_progress() {
        let mut inbound = rstack_bytes();
        // The peer only ever re-sends RSTACK — never an ACK/NAK/DATA that
        // would actually acknowledge our pending frame. None of these make
        // window progress, so MAX_STRAY_FRAMES bounds the spin instead of
        // looping forever (distinct from MAX_RETRANSMITS, which only
        // counts NAK/timeout rounds).
        for _ in 0..=MAX_STRAY_FRAMES {
            inbound.extend(rstack_bytes());
        }
        let mut transport = MockTransport::new(&inbound);
        let mut host = AshHost::connect(&mut transport).unwrap();

        assert!(matches!(
            host.send_batch(&[&[1]]),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn connect_with_window_of_one_behaves_like_stop_and_wait() {
        let mut inbound = rstack_bytes();
        inbound.extend(Frame::Ack { ack_num: 1 }.encode());
        inbound.extend(Frame::Ack { ack_num: 2 }.encode());
        let mut transport = MockTransport::new(&inbound);
        let mut host = AshHost::connect_with_window(&mut transport, 1).unwrap();

        // One ACK per payload, same as `send_data` — proves `window_size` gates it.
        host.send_batch(&[&[1], &[2]]).unwrap();
    }

    #[test]
    fn write_data_frame_blocks_while_flow_paused_then_resumes_on_xon() {
        let mut inbound = rstack_bytes();
        // XOFF arrives while the first send_data waits for its ACK; read_frame
        // consumes it (updating flow_paused) while scanning for that ACK's
        // closing flag, so the link is still paused once send_data returns.
        inbound.push(XOFF);
        inbound.extend(Frame::Ack { ack_num: 1 }.encode());
        inbound.push(XON);
        inbound.extend(Frame::Ack { ack_num: 2 }.encode());
        let mut transport = MockTransport::new(&inbound);
        let mut host = AshHost::connect(&mut transport).unwrap();

        host.send_data(&[1]).unwrap();
        assert!(host.flow_paused);

        // The second send waits out the pause until wait_while_flow_paused
        // reads past XON, stashing (not losing) the ACK read along the way.
        host.send_data(&[2]).unwrap();
        assert!(!host.flow_paused);
    }

    #[test]
    fn write_data_frame_gives_up_if_xoff_never_clears() {
        let mut inbound = rstack_bytes();
        inbound.push(XOFF);
        inbound.extend(Frame::Ack { ack_num: 1 }.encode());
        // No XON ever follows.
        let mut transport = MockTransport::new(&inbound);
        let mut host = AshHost::connect(&mut transport).unwrap();

        host.send_data(&[1]).unwrap();
        assert!(host.flow_paused);

        // MAX_XOFF_WAITS bounds the wait instead of hanging forever.
        assert!(matches!(
            host.send_data(&[2]),
            Err(SerialDriverError::Timeout)
        ));
    }

    #[test]
    fn receive_data_accepts_the_expected_frame_and_sends_an_ack() {
        // Queued up front: connect() borrows transport for host's lifetime.
        let mut inbound = rstack_bytes();
        inbound.extend(
            Frame::Data {
                frm_num: 0,
                ack_num: 0,
                retransmit: false,
                payload: vec![0xAB, 0xCD],
            }
            .encode(),
        );
        let mut transport = MockTransport::new(&inbound);
        let mut host = AshHost::connect(&mut transport).unwrap();

        let payload = host.receive_data().unwrap();
        assert_eq!(payload, vec![0xAB, 0xCD]);
        assert_eq!(host.expected_frm_num, 1);

        assert!(!transport.outbound.is_empty()); // an ACK was written back
    }

    #[test]
    fn receive_data_naks_an_out_of_order_frame_then_accepts_the_right_one() {
        let mut inbound = rstack_bytes();
        // frm_num 3 arrives when 0 is expected: should be NAK'd, not accepted.
        inbound.extend(
            Frame::Data {
                frm_num: 3,
                ack_num: 0,
                retransmit: false,
                payload: vec![0xFF],
            }
            .encode(),
        );
        inbound.extend(
            Frame::Data {
                frm_num: 0,
                ack_num: 0,
                retransmit: false,
                payload: vec![0xAB],
            }
            .encode(),
        );
        let mut transport = MockTransport::new(&inbound);
        let mut host = AshHost::connect(&mut transport).unwrap();

        let payload = host.receive_data().unwrap();
        assert_eq!(payload, vec![0xAB]);
    }

    #[test]
    fn receive_data_gives_up_after_too_many_stray_frames_instead_of_hanging_forever() {
        let mut inbound = rstack_bytes();
        // Only ever ACKs, never a DATA frame: MAX_STRAY_FRAMES bounds the
        // skip instead of looping forever.
        for ack_num in 0..=MAX_STRAY_FRAMES as u8 {
            inbound.extend(Frame::Ack { ack_num }.encode());
        }
        let mut transport = MockTransport::new(&inbound);
        let mut host = AshHost::connect(&mut transport).unwrap();

        assert!(matches!(
            host.receive_data(),
            Err(SerialDriverError::Malformed(_))
        ));
    }

    #[test]
    fn send_data_accepts_a_piggybacked_ack_on_a_peer_data_frame() {
        let mut inbound = rstack_bytes();
        // Instead of a plain ACK, the peer's own (unsolicited) DATA frame
        // carries ack_num=1, acknowledging our frm_num 0 by piggyback.
        inbound.extend(
            Frame::Data {
                frm_num: 0,
                ack_num: 1,
                retransmit: false,
                payload: vec![0x77],
            }
            .encode(),
        );
        let mut transport = MockTransport::new(&inbound);
        let mut host = AshHost::connect(&mut transport).unwrap();

        host.send_data(&[1]).unwrap();
        assert_eq!(host.next_frm_num, 1);

        // The piggybacking frame wasn't dropped — it's queued for the
        // next receive_data call.
        let payload = host.receive_data().unwrap();
        assert_eq!(payload, vec![0x77]);
    }

    #[test]
    fn apply_cumulative_ack_ignores_stale_ack_num() {
        let mut window = VecDeque::from([(2u8, vec![1]), (3u8, vec![2])]);
        apply_cumulative_ack(&mut window, 1); // stale ack_num (advance = 7 > len 2)
        assert_eq!(window.len(), 2);
        apply_cumulative_ack(&mut window, 4); // valid ack_num covering both
        assert!(window.is_empty());
    }

    #[test]
    fn frame_decode_accepts_nrdy_ack_and_nak() {
        // 0x80 | 0x08 (nRdy) | 3
        let mut body = vec![0x8B];
        let crc = crc16_ccitt(&body);
        body.extend_from_slice(&crc.to_be_bytes());
        let mut stuffed = stuff(&body);
        stuffed.push(FLAG);
        let raw_ack = read_frame(&mut std::io::Cursor::new(&stuffed), &mut false).unwrap();
        assert_eq!(Frame::decode(&raw_ack).unwrap(), Frame::Ack { ack_num: 3 });

        let mut nak_body = vec![0xAD]; // 0xA0 | 0x08 (nRdy) | 5
        let nak_crc = crc16_ccitt(&nak_body);
        nak_body.extend_from_slice(&nak_crc.to_be_bytes());
        let mut nak_stuffed = stuff(&nak_body);
        nak_stuffed.push(FLAG);
        let raw_nak = read_frame(&mut std::io::Cursor::new(&nak_stuffed), &mut false).unwrap();
        assert_eq!(Frame::decode(&raw_nak).unwrap(), Frame::Nak { ack_num: 5 });
    }

    #[test]
    fn send_data_stashes_unexpected_data_frame_with_stale_ack() {
        let mut inbound = rstack_bytes();
        // Peer sends DATA with ack_num=0 (does not ack frm_num=0), then ACK(1).
        inbound.extend(
            Frame::Data {
                frm_num: 0,
                ack_num: 0,
                retransmit: false,
                payload: vec![0x55],
            }
            .encode(),
        );
        inbound.extend(Frame::Ack { ack_num: 1 }.encode());

        let mut transport = MockTransport::new(&inbound);
        let mut host = AshHost::connect(&mut transport).unwrap();
        host.send_data(&[9]).unwrap();
        assert_eq!(host.receive_data().unwrap(), vec![0x55]);
    }

    /// `count` peer DATA frames, each acknowledging one more of ours.
    fn acknowledging_data(count: usize) -> Vec<u8> {
        let mut bytes = rstack_bytes();
        for n in 0..count {
            bytes.extend(
                Frame::Data {
                    frm_num: (n % 8) as u8,
                    ack_num: ((n + 1) % 8) as u8,
                    retransmit: false,
                    payload: vec![0x55],
                }
                .encode(),
            );
        }
        bytes
    }

    #[test]
    fn unread_peer_data_is_bounded() {
        let count = MAX_PENDING_FRAMES + 1;
        let mut transport = MockTransport::new(&acknowledging_data(count));
        let mut host = AshHost::connect(&mut transport).unwrap();
        let payloads = vec![&[1u8][..]; count];
        assert!(matches!(
            host.send_batch(&payloads),
            Err(SerialDriverError::Malformed(_))
        ));
        assert_eq!(host.pending_frames.len(), MAX_PENDING_FRAMES);
        assert!(matches!(
            host.send_data(&[1]),
            Err(SerialDriverError::Malformed(_))
        ));

        // Nothing was lost, and reading makes room again.
        for _ in 0..MAX_PENDING_FRAMES {
            assert_eq!(host.receive_data().unwrap(), [0x55]);
        }
        assert!(host.pending_frames.is_empty());
    }

    #[test]
    fn unread_peer_data_is_bounded_while_flow_paused() {
        let mut inbound = rstack_bytes();
        inbound.push(XOFF);
        inbound.extend(acknowledging_data(1));
        let mut transport = MockTransport::new(&inbound);
        let mut host = AshHost::connect(&mut transport).unwrap();
        host.flow_paused = true;
        host.pending_frames = vec![Frame::Rst; MAX_PENDING_FRAMES].into();
        assert!(matches!(
            host.wait_while_flow_paused(),
            Err(SerialDriverError::Malformed(_))
        ));
        assert_eq!(host.pending_frames.len(), MAX_PENDING_FRAMES);
    }

    #[test]
    fn read_frame_handles_cancel_or_flag_immediately_after_escape() {
        // ESCAPE followed by CANCEL must restart, then read the valid frame after it.
        let mut wire = vec![ESCAPE, CANCEL];
        wire.extend(Frame::Ack { ack_num: 2 }.encode());
        let mut flow_paused = false;
        let raw = read_frame(&mut std::io::Cursor::new(&wire), &mut flow_paused).unwrap();
        assert_eq!(Frame::decode(&raw).unwrap(), Frame::Ack { ack_num: 2 });
    }
}
