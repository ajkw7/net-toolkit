//! LoRaWAN MAC-layer framing: join-request/accept, data-message FHDR/MIC,
//! and the AES-CMAC/AES-keystream constructions from LoRaWAN 1.0.x
//! section 4. Real PHY transmit/receive (the actual LoRa chirp radio) is
//! left to [`LoraRadio`], since that's hardware this crate can't ship.

use aes::Aes128;
use aes::cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use cmac::{Cmac, Mac};

use crate::error::{CodecError, LinkError};

/// A 128-bit AES key (AppKey, NwkSKey, or AppSKey).
pub type Key128 = [u8; 16];
/// A LoRaWAN device address, assigned by the network at join time.
pub type DevAddr = [u8; 4];

/// A source/sink of raw LoRa PHY frames. No built-in driver ships here —
/// implement this for a real transceiver (SX127x, SX126x, ...).
pub trait LoraRadio {
    /// Transmits `frame` on the LoRa PHY.
    fn transmit(&mut self, frame: &[u8]) -> Result<(), LinkError>;
    /// Blocks until a LoRa PHY frame is received.
    fn receive(&mut self) -> Result<Vec<u8>, LinkError>;
}

/// Always reports [`LinkError::Unavailable`] — the honest default until a
/// real transceiver is wired in.
#[derive(Debug, Default, Clone, Copy)]
pub struct NullLoraRadio;

impl LoraRadio for NullLoraRadio {
    fn transmit(&mut self, _frame: &[u8]) -> Result<(), LinkError> {
        Err(LinkError::Unavailable)
    }

    fn receive(&mut self) -> Result<Vec<u8>, LinkError> {
        Err(LinkError::Unavailable)
    }
}

const MHDR_JOIN_REQUEST: u8 = 0x00;
const MHDR_JOIN_ACCEPT: u8 = 0x20;
const MHDR_UNCONFIRMED_UP: u8 = 0x40;
const MHDR_UNCONFIRMED_DOWN: u8 = 0x60;
const MHDR_CONFIRMED_UP: u8 = 0x80;
const MHDR_CONFIRMED_DOWN: u8 = 0xA0;

fn encode_data_mtype(confirmed: bool, uplink: bool) -> u8 {
    match (confirmed, uplink) {
        (false, true) => MHDR_UNCONFIRMED_UP,
        (false, false) => MHDR_UNCONFIRMED_DOWN,
        (true, true) => MHDR_CONFIRMED_UP,
        (true, false) => MHDR_CONFIRMED_DOWN,
    }
}

fn decode_data_mtype(mhdr: u8) -> Result<(bool, bool), CodecError> {
    match mhdr {
        MHDR_UNCONFIRMED_UP => Ok((false, true)),
        MHDR_UNCONFIRMED_DOWN => Ok((false, false)),
        MHDR_CONFIRMED_UP => Ok((true, true)),
        MHDR_CONFIRMED_DOWN => Ok((true, false)),
        _ => Err(CodecError::InvalidHeader("not a data-message MHDR".into())),
    }
}

fn aes_ecb_encrypt(key: &Key128, block: [u8; 16]) -> [u8; 16] {
    let cipher = Aes128::new(&Array::from(*key));
    let mut b = Array::from(block);
    cipher.encrypt_block(&mut b);
    b.into()
}

fn aes_ecb_decrypt(key: &Key128, block: [u8; 16]) -> [u8; 16] {
    let cipher = Aes128::new(&Array::from(*key));
    let mut b = Array::from(block);
    cipher.decrypt_block(&mut b);
    b.into()
}

fn cmac128(key: &Key128, data: &[u8]) -> [u8; 16] {
    let mut mac = Cmac::<Aes128>::new_from_slice(key).expect("key is 16 bytes");
    mac.update(data);
    let tag: [u8; 16] = mac.finalize().into_bytes().into();
    tag
}

fn mic4(key: &Key128, data: &[u8]) -> [u8; 4] {
    let full = cmac128(key, data);
    [full[0], full[1], full[2], full[3]]
}

/// Verifies a 4-byte truncated MIC in constant time (`Mac::verify_truncated_left`,
/// backed by `subtle::ConstantTimeEq`) — a plain `!=` comparison on a MAC tag
/// short-circuits at the first differing byte, leaking how many leading bytes
/// matched through timing, which is exactly the oracle a MIC exists to deny.
fn verify_mic4(key: &Key128, data: &[u8], expected: &[u8]) -> Result<(), CodecError> {
    let mut mac = Cmac::<Aes128>::new_from_slice(key).expect("key is 16 bytes");
    mac.update(data);
    mac.verify_truncated_left(expected)
        .map_err(|_| CodecError::MicMismatch)
}

/// A LoRaWAN join-request message (LoRaWAN 1.0.x section 6.2.4).
pub struct JoinRequest {
    /// The application identifier (AppEUI/JoinEUI), 8 bytes.
    pub app_eui: [u8; 8],
    /// The device's globally unique identifier (DevEUI), 8 bytes.
    pub dev_eui: [u8; 8],
    /// A per-join random nonce the network uses to detect replay.
    pub dev_nonce: [u8; 2],
}

/// Builds a join-request frame, appending its 4-byte MIC.
pub fn build_join_request(app_key: &Key128, jr: &JoinRequest) -> Vec<u8> {
    let mut msg = Vec::with_capacity(19);
    msg.push(MHDR_JOIN_REQUEST);
    msg.extend_from_slice(&jr.app_eui);
    msg.extend_from_slice(&jr.dev_eui);
    msg.extend_from_slice(&jr.dev_nonce);
    let mic = mic4(app_key, &msg);
    msg.extend_from_slice(&mic);
    msg
}

/// Parses and MIC-verifies a join-request frame.
pub fn parse_join_request(app_key: &Key128, data: &[u8]) -> Result<JoinRequest, CodecError> {
    if data.len() != 23 {
        return Err(CodecError::Truncated);
    }
    if data.first() != Some(&MHDR_JOIN_REQUEST) {
        return Err(CodecError::InvalidHeader("not a join-request MHDR".into()));
    }
    verify_mic4(
        app_key,
        data.get(..19).expect("data.len() == 23 checked above"),
        data.get(19..23).expect("data.len() == 23 checked above"),
    )?;
    Ok(JoinRequest {
        app_eui: data
            .get(1..9)
            .and_then(|s| s.try_into().ok())
            .expect("data.len() == 23 checked above, so 1..9 is always in range"),
        dev_eui: data
            .get(9..17)
            .and_then(|s| s.try_into().ok())
            .expect("data.len() == 23 checked above, so 9..17 is always in range"),
        dev_nonce: data
            .get(17..19)
            .and_then(|s| s.try_into().ok())
            .expect("data.len() == 23 checked above, so 17..19 is always in range"),
    })
}

/// A LoRaWAN join-accept message (LoRaWAN 1.0.x section 6.2.5).
pub struct JoinAccept {
    /// Network-server-generated join nonce, 3 bytes.
    pub app_nonce: [u8; 3],
    /// The network identifier, 3 bytes.
    pub net_id: [u8; 3],
    /// The device address assigned to the device for this session.
    pub dev_addr: DevAddr,
    /// RX1 delay offset / RX2 data rate settings byte.
    pub dl_settings: u8,
    /// Delay in seconds between the uplink and the RX1 window.
    pub rx_delay: u8,
    /// Optional additional channel frequencies (CFList) for the join network.
    pub cf_list: Option<[u8; 16]>,
}

/// LoRaWAN join-accept "encryption" (LoRaWAN 1.0.x section 6.2.5): AES
/// run in the *decrypt* direction, one 16-byte block at a time,
/// independently — there's no IV and no chaining between blocks, so a
/// real end-device recovers it with a plain per-block AES-encrypt.
/// Verified against LoRaMac-node's `SecureElementProcessJoinAccept` and
/// `brocaar/lorawan`'s `EncryptJoinAcceptPayload`/
/// `DecryptJoinAcceptPayload`, both of which call the cipher primitive
/// directly on each 16-byte block with no value threaded between
/// iterations — chaining a previous block's output into the next (as a
/// CBC mode would) produces a result that doesn't match either reference
/// implementation for any join-accept longer than one block (i.e. one
/// that carries a CFList).
fn join_accept_cipher(key: &Key128, blocks: &[u8], encrypt_direction: bool) -> Vec<u8> {
    debug_assert!(
        blocks.len().is_multiple_of(16),
        "join-accept ciphertext must be a whole number of 16-byte blocks"
    );
    let mut out = Vec::with_capacity(blocks.len());
    for chunk in blocks.chunks(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(chunk);
        let out_block = if encrypt_direction {
            aes_ecb_decrypt(key, block)
        } else {
            aes_ecb_encrypt(key, block)
        };
        out.extend_from_slice(&out_block);
    }
    out
}

/// Builds and encrypts a join-accept frame, appending its MIC before ciphering.
pub fn build_join_accept(app_key: &Key128, ja: &JoinAccept) -> Vec<u8> {
    let mut plain = Vec::with_capacity(1 + 12 + 16);
    plain.push(MHDR_JOIN_ACCEPT);
    plain.extend_from_slice(&ja.app_nonce);
    plain.extend_from_slice(&ja.net_id);
    plain.extend_from_slice(&ja.dev_addr);
    plain.push(ja.dl_settings);
    plain.push(ja.rx_delay);
    if let Some(cf) = &ja.cf_list {
        plain.extend_from_slice(cf);
    }
    let mic = mic4(app_key, &plain);

    let mut to_cipher = plain
        .get(1..)
        .expect("plain always starts with a pushed MHDR byte, so it's never empty")
        .to_vec();
    to_cipher.extend_from_slice(&mic);
    let ciphered = join_accept_cipher(app_key, &to_cipher, true);

    let mut out = Vec::with_capacity(1 + ciphered.len());
    out.push(MHDR_JOIN_ACCEPT);
    out.extend_from_slice(&ciphered);
    out
}

/// Decrypts and MIC-verifies a join-accept frame.
pub fn parse_join_accept(app_key: &Key128, data: &[u8]) -> Result<JoinAccept, CodecError> {
    if data.len() != 17 && data.len() != 33 {
        return Err(CodecError::Truncated);
    }
    if data.first() != Some(&MHDR_JOIN_ACCEPT) {
        return Err(CodecError::InvalidHeader("not a join-accept MHDR".into()));
    }
    let deciphered = join_accept_cipher(
        app_key,
        data.get(1..)
            .expect("data.len() is 17 or 33 checked above, so always >= 1"),
        false,
    );
    let (body, mic) = deciphered.split_at(deciphered.len() - 4);

    let mut plain = Vec::with_capacity(1 + body.len());
    plain.push(MHDR_JOIN_ACCEPT);
    plain.extend_from_slice(body);
    verify_mic4(app_key, &plain, mic)?;

    let cf_list = if body.len() == 28 {
        Some(
            body.get(12..28)
                .and_then(|s| s.try_into().ok())
                .expect("body.len() == 28 checked above, so 12..28 is always in range"),
        )
    } else {
        None
    };

    Ok(JoinAccept {
        // body.len() is 12 or 28 (deciphered.len() is 16 or 32 for the two
        // legal `data.len()` values checked above, minus the 4-byte MIC),
        // so 0..10 is always in range regardless of which branch ran.
        app_nonce: body
            .get(0..3)
            .and_then(|s| s.try_into().ok())
            .expect("body.len() is always >= 12"),
        net_id: body
            .get(3..6)
            .and_then(|s| s.try_into().ok())
            .expect("body.len() is always >= 12"),
        dev_addr: body
            .get(6..10)
            .and_then(|s| s.try_into().ok())
            .expect("body.len() is always >= 12"),
        dl_settings: *body.get(10).expect("body.len() is always >= 12"),
        rx_delay: *body.get(11).expect("body.len() is always >= 12"),
        cf_list,
    })
}

/// Encrypts/decrypts FRMPayload (symmetric: XOR keystream). `fcnt` is the
/// full 32-bit frame counter the session tracks; only its low 16 bits ride
/// on the wire in FHDR.
pub fn cipher_frm_payload(
    key: &Key128,
    dev_addr: DevAddr,
    fcnt: u32,
    uplink: bool,
    data: &[u8],
) -> Vec<u8> {
    // The block index is a single wire byte (1..=255); wrapping past 255
    // would reuse a keystream block against different plaintext, which is a
    // nonce-reuse break of the cipher, not just a wire-format quirk.
    assert!(
        data.len() <= 255 * 16,
        "FRMPayload of {} bytes exceeds the 4080-byte (255-block) keystream limit",
        data.len()
    );
    let dir = u8::from(!uplink);
    let mut out = Vec::with_capacity(data.len());
    // Not `(1_u8..).zip(...)`: that range's iterator computes `255 + 1`
    // internally before it can yield 255, panicking exactly at the
    // largest size the assert above declares legal (4080 bytes = 255
    // full blocks). `enumerate()` (usize) sidesteps it.
    for (index, chunk) in data.chunks(16).enumerate() {
        let block_index = (index + 1) as u8;
        let mut a = [0u8; 16];
        a[0] = 0x01;
        a[5] = dir;
        a[6..10].copy_from_slice(&dev_addr);
        a[10..14].copy_from_slice(&fcnt.to_le_bytes());
        a[15] = block_index;
        let keystream = aes_ecb_encrypt(key, a);
        for (c, k) in chunk.iter().zip(keystream.iter()) {
            out.push(c ^ k);
        }
    }
    debug_assert_eq!(
        out.len(),
        data.len(),
        "XOR keystream cipher must preserve length"
    );
    out
}

/// Everything `compute_data_mic` needs about the message besides the key
/// and MHDR — grouped so the function takes 3 arguments instead of 9.
struct DataMicInput<'a> {
    dev_addr: DevAddr,
    fctrl: u8,
    fcnt: u32,
    fopts: &'a [u8],
    fport: Option<u8>,
    frm_payload: &'a [u8],
    uplink: bool,
}

/// Builds the CMAC input (`B0 || msg`, LoRaWAN 1.0.x section 4.4) shared by
/// [`compute_data_mic`] (building a frame) and [`verify_data_mic`] (checking one).
fn build_mic_message(mhdr: u8, input: &DataMicInput) -> Vec<u8> {
    let dir = u8::from(!input.uplink);

    let mut msg = Vec::new();
    msg.push(mhdr);
    msg.extend_from_slice(&input.dev_addr);
    msg.push(input.fctrl);
    msg.extend_from_slice(&(input.fcnt as u16).to_le_bytes());
    msg.extend_from_slice(input.fopts);
    if let Some(p) = input.fport {
        msg.push(p);
    }
    msg.extend_from_slice(input.frm_payload);

    let mut b0 = [0u8; 16];
    b0[0] = 0x49;
    b0[5] = dir;
    b0[6..10].copy_from_slice(&input.dev_addr);
    b0[10..14].copy_from_slice(&input.fcnt.to_le_bytes());
    // Both call sites reject a `msg` this long (with a `CodecError`, since
    // one of them sees attacker-controlled frame data) before ever calling
    // this function, precisely so this truncating cast is safe.
    debug_assert!(
        msg.len() <= 255,
        "B0[15] is a single byte; msg.len() must fit or the MIC covers a truncated length"
    );
    b0[15] = msg.len() as u8;

    let mut full = Vec::with_capacity(16 + msg.len());
    full.extend_from_slice(&b0);
    full.extend_from_slice(&msg);
    full
}

fn compute_data_mic(key: &Key128, mhdr: u8, input: &DataMicInput) -> [u8; 4] {
    mic4(key, &build_mic_message(mhdr, input))
}

/// Verifies a data-message MIC in constant time — see [`verify_mic4`].
fn verify_data_mic(
    key: &Key128,
    mhdr: u8,
    input: &DataMicInput,
    expected: &[u8],
) -> Result<(), CodecError> {
    verify_mic4(key, &build_mic_message(mhdr, input), expected)
}

/// A LoRaWAN data-message MAC frame (FHDR + FPort + FRMPayload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataMessage {
    /// Whether this is a confirmed (vs. unconfirmed) data message.
    pub confirmed: bool,
    /// Whether this message is uplink (device to network) vs. downlink.
    pub uplink: bool,
    /// The device address this message belongs to.
    pub dev_addr: DevAddr,
    /// The FCtrl byte (ADR/ACK/FPending flags plus the FOptsLen nibble).
    pub fctrl: u8,
    /// The full 32-bit frame counter; only its low 16 bits ride on the wire.
    pub fcnt: u32,
    /// MAC commands piggybacked in FOpts (max 15 bytes).
    pub fopts: Vec<u8>,
    /// FPort; `Some(0)` means FRMPayload is MAC-command-only, ciphered with NwkSKey.
    pub fport: Option<u8>,
    /// Plaintext application payload.
    pub payload: Vec<u8>,
}

/// Rejects a body too large for `compute_data_mic`'s single-byte B0[15]
/// length field; must run before `cipher_frm_payload`, whose own 255-block
/// limit panics instead of returning `Result`.
fn check_mic_block_length(
    fopts_len: usize,
    has_fport: bool,
    frm_payload_len: usize,
) -> Result<(), CodecError> {
    let mic_msg_len = 1 + 4 + 1 + 2 + fopts_len + usize::from(has_fport) + frm_payload_len;
    if mic_msg_len > 255 {
        return Err(CodecError::InvalidHeader(
            "FRMPayload too large for MIC block-length field".into(),
        ));
    }
    Ok(())
}

/// Enforces LoRaWAN 1.0.x §4.3.1.6 / §4.3.2 framing rules:
/// - `FPort` is mandatory whenever `FRMPayload` is non-empty.
/// - `FPort == 0` (MAC commands in `FRMPayload`) cannot be combined with
///   non-empty `FOpts`.
fn validate_fport_and_fopts(
    fopts: &[u8],
    fport: Option<u8>,
    payload: &[u8],
) -> Result<(), CodecError> {
    if fport.is_none() && !payload.is_empty() {
        return Err(CodecError::InvalidHeader(
            "FPort is required when FRMPayload is non-empty".into(),
        ));
    }
    if fport == Some(0) && !fopts.is_empty() {
        return Err(CodecError::InvalidHeader(
            "FPort 0 cannot be combined with non-empty FOpts".into(),
        ));
    }
    Ok(())
}

/// Builds, ciphers, and MICs a data-message frame.
pub fn build_data_message(
    nwk_skey: &Key128,
    app_skey: &Key128,
    msg: &DataMessage,
) -> Result<Vec<u8>, CodecError> {
    if msg.fopts.len() > 0x0F {
        return Err(CodecError::InvalidHeader(
            "FOpts longer than 15 bytes doesn't fit the FCtrl length nibble".into(),
        ));
    }
    validate_fport_and_fopts(&msg.fopts, msg.fport, &msg.payload)?;
    // FOptsLen (FCtrl's low nibble) must match the actual FOpts carried,
    // or a parser deriving FOpts length from FCtrl (as parse_data_message
    // does) reads a different message than the one just MIC'd here.
    let fctrl = (msg.fctrl & 0xF0) | (msg.fopts.len() as u8);

    check_mic_block_length(msg.fopts.len(), msg.fport.is_some(), msg.payload.len())?;

    let mhdr = encode_data_mtype(msg.confirmed, msg.uplink);
    let payload_key = if msg.fport == Some(0) {
        nwk_skey
    } else {
        app_skey
    };
    let encrypted = cipher_frm_payload(
        payload_key,
        msg.dev_addr,
        msg.fcnt,
        msg.uplink,
        &msg.payload,
    );

    let mut out = Vec::new();
    out.push(mhdr);
    out.extend_from_slice(&msg.dev_addr);
    out.push(fctrl);
    out.extend_from_slice(&(msg.fcnt as u16).to_le_bytes());
    out.extend_from_slice(&msg.fopts);
    if let Some(p) = msg.fport {
        out.push(p);
    }
    out.extend_from_slice(&encrypted);

    let mic = compute_data_mic(
        nwk_skey,
        mhdr,
        &DataMicInput {
            dev_addr: msg.dev_addr,
            fctrl,
            fcnt: msg.fcnt,
            fopts: &msg.fopts,
            fport: msg.fport,
            frm_payload: &encrypted,
            uplink: msg.uplink,
        },
    );
    out.extend_from_slice(&mic);
    Ok(out)
}

/// `fcnt_full` is the session's tracked 32-bit counter; the wire's 16-bit
/// FCnt is checked against its low bits.
pub fn parse_data_message(
    data: &[u8],
    nwk_skey: &Key128,
    app_skey: &Key128,
    fcnt_full: u32,
) -> Result<DataMessage, CodecError> {
    let (mhdr, confirmed, uplink, dev_addr, fctrl, fopts_len) =
        parse_data_message_header(data, fcnt_full)?;
    let body = split_data_message_body(data, fopts_len)?;
    validate_fport_and_fopts(&body.fopts, body.fport, body.frm_payload)?;

    check_mic_block_length(
        body.fopts.len(),
        body.fport.is_some(),
        body.frm_payload.len(),
    )?;

    verify_data_mic(
        nwk_skey,
        mhdr,
        &DataMicInput {
            dev_addr,
            fctrl,
            fcnt: fcnt_full,
            fopts: &body.fopts,
            fport: body.fport,
            frm_payload: body.frm_payload,
            uplink,
        },
        body.mic,
    )?;

    let payload_key = if body.fport == Some(0) {
        nwk_skey
    } else {
        app_skey
    };
    let payload = cipher_frm_payload(payload_key, dev_addr, fcnt_full, uplink, body.frm_payload);

    Ok(DataMessage {
        confirmed,
        uplink,
        dev_addr,
        fctrl,
        fcnt: fcnt_full,
        fopts: body.fopts,
        fport: body.fport,
        payload,
    })
}

/// Parses MHDR/DevAddr/FCtrl and validates the wire FCnt against the
/// session's tracked counter. Returns `(mhdr, confirmed, uplink,
/// dev_addr, fctrl, fopts_len)`.
fn parse_data_message_header(
    data: &[u8],
    fcnt_full: u32,
) -> Result<(u8, bool, bool, DevAddr, u8, usize), CodecError> {
    if data.len() < 1 + 4 + 1 + 2 + 4 {
        return Err(CodecError::Truncated);
    }
    let mhdr = *data.first().expect("data.len() >= 12 checked above");
    let (confirmed, uplink) = decode_data_mtype(mhdr)?;

    let dev_addr: DevAddr = data
        .get(1..5)
        .and_then(|s| s.try_into().ok())
        .expect("data.len() >= 12 checked above, so 1..5 is always in range");
    let fctrl = *data.get(5).expect("data.len() >= 12 checked above");
    let fopts_len = (fctrl & 0x0F) as usize;
    let fcnt_bytes: [u8; 2] = data
        .get(6..8)
        .and_then(|s| s.try_into().ok())
        .expect("data.len() >= 12 checked above");
    let fcnt_lo = u16::from_le_bytes(fcnt_bytes);
    if fcnt_full as u16 != fcnt_lo {
        return Err(CodecError::InvalidHeader(
            "FCnt does not match session counter".into(),
        ));
    }
    Ok((mhdr, confirmed, uplink, dev_addr, fctrl, fopts_len))
}

/// The body fields after the fixed 8-byte header: FOpts, FPort (if
/// present), FRMPayload, and the trailing 4-byte MIC.
struct DataMessageBody<'a> {
    fopts: Vec<u8>,
    fport: Option<u8>,
    frm_payload: &'a [u8],
    mic: &'a [u8],
}

fn split_data_message_body(
    data: &[u8],
    fopts_len: usize,
) -> Result<DataMessageBody<'_>, CodecError> {
    let mut idx = 8;
    if data.len() < idx + fopts_len + 4 {
        return Err(CodecError::Truncated);
    }
    let fopts = data
        .get(idx..idx + fopts_len)
        .expect("data.len() >= idx + fopts_len + 4 checked above")
        .to_vec();
    idx += fopts_len;

    let mic_start = data.len() - 4;
    debug_assert!(
        idx <= mic_start,
        "FOpts parsing must not run past where the MIC starts"
    );
    let (fport, frm_payload) = if idx < mic_start {
        let fport = *data.get(idx).expect("idx < mic_start checked above");
        (
            Some(fport),
            data.get(idx + 1..mic_start)
                .expect("idx < mic_start checked above"),
        )
    } else {
        (
            None,
            data.get(idx..mic_start)
                .expect("idx <= mic_start checked above via the debug_assert above"),
        )
    };
    let mic = data.get(mic_start..).expect("mic_start == data.len() - 4");
    Ok(DataMessageBody {
        fopts,
        fport,
        frm_payload,
        mic,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP_KEY: Key128 = [0x2b; 16];
    const NWK_SKEY: Key128 = [0x3c; 16];
    const APP_SKEY: Key128 = [0x4d; 16];

    #[test]
    #[should_panic(expected = "keystream limit")]
    fn cipher_frm_payload_rejects_oversized_input_instead_of_reusing_keystream() {
        let oversized = vec![0u8; 255 * 16 + 1];
        cipher_frm_payload(&APP_KEY, [0, 0, 0, 0], 0, true, &oversized);
    }

    #[test]
    fn cipher_frm_payload_does_not_panic_at_the_255_block_boundary() {
        let max_legal = vec![0u8; 255 * 16];
        let out = cipher_frm_payload(&APP_KEY, [0, 0, 0, 0], 0, true, &max_legal);
        assert_eq!(out.len(), max_legal.len());
    }

    #[test]
    fn join_request_round_trips_and_verifies_mic() {
        let jr = JoinRequest {
            app_eui: [1; 8],
            dev_eui: [2; 8],
            dev_nonce: [0xAA, 0xBB],
        };
        let frame = build_join_request(&APP_KEY, &jr);
        let parsed = parse_join_request(&APP_KEY, &frame).unwrap();
        assert_eq!(parsed.app_eui, jr.app_eui);
        assert_eq!(parsed.dev_eui, jr.dev_eui);
        assert_eq!(parsed.dev_nonce, jr.dev_nonce);
    }

    #[test]
    fn join_request_rejects_tampered_mic() {
        let jr = JoinRequest {
            app_eui: [1; 8],
            dev_eui: [2; 8],
            dev_nonce: [0, 1],
        };
        let mut frame = build_join_request(&APP_KEY, &jr);
        let last = frame.len() - 1;
        *frame
            .get_mut(last)
            .expect("last = frame.len() - 1, always in range for a non-empty frame") ^= 0xFF;
        assert!(matches!(
            parse_join_request(&APP_KEY, &frame),
            Err(CodecError::MicMismatch)
        ));
    }

    #[test]
    fn join_accept_round_trips_without_cflist() {
        let ja = JoinAccept {
            app_nonce: [1, 2, 3],
            net_id: [4, 5, 6],
            dev_addr: [0xDE, 0xAD, 0xBE, 0xEF],
            dl_settings: 0,
            rx_delay: 1,
            cf_list: None,
        };
        let frame = build_join_accept(&APP_KEY, &ja);
        assert_eq!(frame.len(), 1 + 16);
        let parsed = parse_join_accept(&APP_KEY, &frame).unwrap();
        assert_eq!(parsed.dev_addr, ja.dev_addr);
        assert_eq!(parsed.app_nonce, ja.app_nonce);
        assert!(parsed.cf_list.is_none());
    }

    #[test]
    fn join_accept_round_trips_with_cflist() {
        let ja = JoinAccept {
            app_nonce: [9, 9, 9],
            net_id: [1, 1, 1],
            dev_addr: [1, 2, 3, 4],
            dl_settings: 0x20,
            rx_delay: 5,
            cf_list: Some([7; 16]),
        };
        let frame = build_join_accept(&APP_KEY, &ja);
        assert_eq!(frame.len(), 1 + 32);
        let parsed = parse_join_accept(&APP_KEY, &frame).unwrap();
        assert_eq!(parsed.cf_list, ja.cf_list);
    }

    /// `join_accept_round_trips_with_cflist` alone can't catch a CBC-chaining
    /// bug in `join_accept_cipher`: build+parse using the same (even if
    /// wrongly-chained) function are still self-consistent. This instead
    /// checks each block's ciphertext directly against a one-block
    /// AES-decrypt/-encrypt of its own plaintext, independent of the other
    /// block — the property that lets a real end-device recover a
    /// multi-block join-accept with a plain per-block AES-encrypt.
    #[test]
    fn join_accept_cipher_ciphers_each_block_independently_not_cbc_chained() {
        let block1 = [0xAAu8; 16];
        let block2 = [0xBBu8; 16];
        let mut two_blocks = block1.to_vec();
        two_blocks.extend_from_slice(&block2);

        let ciphered = join_accept_cipher(&APP_KEY, &two_blocks, true);
        assert_eq!(
            ciphered.get(0..16).unwrap(),
            aes_ecb_decrypt(&APP_KEY, block1)
        );
        assert_eq!(
            ciphered.get(16..32).unwrap(),
            aes_ecb_decrypt(&APP_KEY, block2),
            "block 2's ciphertext must be a plain AES-decrypt of its own plaintext, not \
             XORed with block 1's ciphertext first — LoRaWAN join-accept encryption \
             isn't CBC-chained",
        );

        let deciphered = join_accept_cipher(&APP_KEY, &two_blocks, false);
        assert_eq!(
            deciphered.get(0..16).unwrap(),
            aes_ecb_encrypt(&APP_KEY, block1)
        );
        assert_eq!(
            deciphered.get(16..32).unwrap(),
            aes_ecb_encrypt(&APP_KEY, block2)
        );
    }

    #[test]
    fn data_message_round_trips_uplink_with_payload() {
        let msg = DataMessage {
            confirmed: false,
            uplink: true,
            dev_addr: [1, 2, 3, 4],
            fctrl: 0,
            fcnt: 42,
            fopts: vec![],
            fport: Some(1),
            payload: b"hello lorawan".to_vec(),
        };
        let frame = build_data_message(&NWK_SKEY, &APP_SKEY, &msg).unwrap();
        let parsed = parse_data_message(&frame, &NWK_SKEY, &APP_SKEY, 42).unwrap();
        assert_eq!(parsed, msg);
    }

    #[test]
    fn data_message_round_trips_downlink_mac_only() {
        let msg = DataMessage {
            confirmed: true,
            uplink: false,
            dev_addr: [9, 9, 9, 9],
            fctrl: 0,
            fcnt: 7,
            fopts: vec![],
            fport: None,
            payload: vec![],
        };
        let frame = build_data_message(&NWK_SKEY, &APP_SKEY, &msg).unwrap();
        let parsed = parse_data_message(&frame, &NWK_SKEY, &APP_SKEY, 7).unwrap();
        assert_eq!(parsed, msg);
    }

    #[test]
    fn data_message_with_fopts_round_trips() {
        let msg = DataMessage {
            confirmed: false,
            uplink: true,
            dev_addr: [1, 1, 1, 1],
            fctrl: 0x03,
            fcnt: 100,
            fopts: vec![0x02, 0x03, 0x00],
            fport: Some(10),
            payload: b"x".to_vec(),
        };
        let frame = build_data_message(&NWK_SKEY, &APP_SKEY, &msg).unwrap();
        let parsed = parse_data_message(&frame, &NWK_SKEY, &APP_SKEY, 100).unwrap();
        assert_eq!(parsed, msg);
    }

    #[test]
    fn build_data_message_derives_foptslen_instead_of_trusting_the_caller() {
        let msg = DataMessage {
            confirmed: false,
            uplink: true,
            dev_addr: [1, 1, 1, 1],
            fctrl: 0, // deliberately wrong: doesn't encode fopts.len()
            fcnt: 5,
            fopts: vec![0xAA, 0xBB],
            fport: Some(1),
            payload: b"hi".to_vec(),
        };
        let frame = build_data_message(&NWK_SKEY, &APP_SKEY, &msg).unwrap();
        let parsed = parse_data_message(&frame, &NWK_SKEY, &APP_SKEY, 5).unwrap();
        assert_eq!(parsed.fopts, msg.fopts);
        assert_eq!(parsed.fport, msg.fport);
        assert_eq!(parsed.payload, msg.payload);
    }

    #[test]
    fn build_data_message_rejects_fopts_longer_than_the_fctrl_nibble_can_hold() {
        let msg = DataMessage {
            confirmed: false,
            uplink: true,
            dev_addr: [1, 1, 1, 1],
            fctrl: 0,
            fcnt: 5,
            fopts: vec![0; 16],
            fport: Some(1),
            payload: vec![],
        };
        assert!(matches!(
            build_data_message(&NWK_SKEY, &APP_SKEY, &msg),
            Err(CodecError::InvalidHeader(_))
        ));
    }

    #[test]
    fn data_message_rejects_wrong_session_key() {
        let msg = DataMessage {
            confirmed: false,
            uplink: true,
            dev_addr: [1, 2, 3, 4],
            fctrl: 0,
            fcnt: 1,
            fopts: vec![],
            fport: Some(1),
            payload: b"secret".to_vec(),
        };
        let frame = build_data_message(&NWK_SKEY, &APP_SKEY, &msg).unwrap();
        let wrong_key: Key128 = [0xFF; 16];
        assert!(matches!(
            parse_data_message(&frame, &wrong_key, &APP_SKEY, 1),
            Err(CodecError::MicMismatch)
        ));
    }

    #[test]
    fn build_data_message_rejects_payload_without_fport() {
        let msg = DataMessage {
            confirmed: false,
            uplink: true,
            dev_addr: [1, 1, 1, 1],
            fctrl: 0,
            fcnt: 5,
            fopts: vec![],
            fport: None,
            payload: b"oops".to_vec(),
        };
        assert!(matches!(
            build_data_message(&NWK_SKEY, &APP_SKEY, &msg),
            Err(CodecError::InvalidHeader(_))
        ));
    }

    #[test]
    fn fport_zero_with_non_empty_fopts_is_rejected_on_build_and_parse() {
        let msg = DataMessage {
            confirmed: false,
            uplink: true,
            dev_addr: [1, 1, 1, 1],
            fctrl: 0,
            fcnt: 5,
            fopts: vec![0x02],
            fport: Some(0),
            payload: vec![0x01],
        };
        assert!(matches!(
            build_data_message(&NWK_SKEY, &APP_SKEY, &msg),
            Err(CodecError::InvalidHeader(_))
        ));

        // Raw frame with FOptsLen=1 and FPort=0.
        let mut raw = vec![MHDR_UNCONFIRMED_UP, 1, 1, 1, 1, 0x01, 5, 0, 0x02, 0x00];
        raw.extend_from_slice(&[0u8; 4]); // dummy MIC; rejected before MIC check
        assert!(matches!(
            parse_data_message(&raw, &NWK_SKEY, &APP_SKEY, 5),
            Err(CodecError::InvalidHeader(_))
        ));
    }

    #[test]
    fn null_radio_reports_unavailable() {
        let mut radio = NullLoraRadio;
        assert!(matches!(radio.transmit(&[1]), Err(LinkError::Unavailable)));
        assert!(matches!(radio.receive(), Err(LinkError::Unavailable)));
    }
}
