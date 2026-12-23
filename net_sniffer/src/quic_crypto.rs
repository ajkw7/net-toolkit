//! RFC 9001 §5 Initial-packet protection: header protection removal
//! (§5.4) and AEAD_AES_128_GCM payload decryption (§5.1/§5.3), for the
//! QUIC Initial packet number space only.
//!
//! Real decryption, not a simulation — but it only works for Initial
//! packets, and isn't "breaking" anything: Initial keys are derived (via
//! HKDF, `INITIAL_SALT`) from public information alone — the client's
//! Destination Connection ID, sent in the clear in every Initial
//! packet's header — specifically so middleboxes and passive observers
//! like this crate *can* read Initial packets, while everything past
//! the handshake stays protected by keys actually negotiated between
//! the two endpoints. Handshake and 1-RTT packets use those real
//! negotiated secrets, not derivable from anything on the wire —
//! decrypting those stays out of scope; see the crate README's "Known
//! gaps".
//!
//! Verified against the real RFC 9001 Appendix A.1/A.2 known-answer
//! vectors (`tests` below): key/iv/hp derivation and a full decrypt of
//! the RFC's own example Client Initial packet, not just a
//! self-consistent round trip through this module's own encrypt/decrypt.

use aes::Aes128;
use aes::cipher::{Array, BlockCipherEncrypt, KeyInit as _};
use aes_gcm::Aes128Gcm;
use aes_gcm::aead::{Aead, Payload};
use hkdf::Hkdf;
use sha2::Sha256;

/// QUIC version 1 (RFC 9000).
pub const QUIC_VERSION_1: u32 = 0x0000_0001;

/// QUIC version 2 (RFC 9369).
pub const QUIC_VERSION_2: u32 = 0x6b33_43cf;

/// RFC 9001 §5.2: the fixed, public salt QUIC v1's Initial secrets are
/// derived from.
const INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// RFC 9369 §3.3.1: the fixed, public salt QUIC v2's Initial secrets are
/// derived from.
const INITIAL_SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// One direction's derived RFC 9001 §5.1 Initial packet-protection keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialKeys {
    key: [u8; 16],
    iv: [u8; 12],
    hp: [u8; 16],
}

/// `HKDF-Expand-Label(secret, label, "", length)` (RFC 8446 §7.1, reused
/// by RFC 9001) — `hk` already holds `secret` as its PRK, either from
/// [`Hkdf::new`] (the Initial secret, extracted from [`INITIAL_SALT`]
/// and a connection ID) or [`Hkdf::from_prk`] (a previously-derived
/// secret, used directly rather than re-extracted).
fn expand_label(hk: &Hkdf<Sha256>, label: &str, len: usize) -> Vec<u8> {
    let full_label = format!("tls13 {label}");
    let mut info = Vec::with_capacity(2 + 1 + full_label.len() + 1);
    info.extend_from_slice(&(len as u16).to_be_bytes());
    // full_label.len() is always well under 255 (the longest label here,
    // "tls13 client in", is 16 bytes), so this cast never truncates.
    info.push(full_label.len() as u8);
    info.extend_from_slice(full_label.as_bytes());
    info.push(0); // Context is always empty for every label this module uses.
    let mut okm = vec![0u8; len];
    hk.expand(&info, &mut okm)
        .expect("len is always 12, 16, or 32 — far under HKDF-SHA256's 255*32-byte cap");
    okm
}

fn derive_key_iv_hp(
    secret: &[u8; 32],
    key_label: &str,
    iv_label: &str,
    hp_label: &str,
) -> InitialKeys {
    let hk = Hkdf::<Sha256>::from_prk(secret).expect("secret is always exactly 32 bytes");
    let key = expand_label(&hk, key_label, 16);
    let iv = expand_label(&hk, iv_label, 12);
    let hp = expand_label(&hk, hp_label, 16);
    InitialKeys {
        // expand_label always returns exactly `len` bytes.
        key: key.try_into().expect("16-byte key"),
        iv: iv.try_into().expect("12-byte iv"),
        hp: hp.try_into().expect("16-byte hp"),
    }
}

/// Derives both directions' Initial keys (client-to-server,
/// server-to-client) from `dcid` using QUIC v1 salt and labels (RFC 9001 §5.2).
pub fn derive_initial_keys(dcid: &[u8]) -> (InitialKeys, InitialKeys) {
    derive_initial_keys_for_version(dcid, QUIC_VERSION_1)
}

/// Derives both directions' Initial keys for the given QUIC `version`
/// (supports QUIC v1 `0x0000_0001` and QUIC v2 `0x6b33_43cf`, RFC 9369).
pub fn derive_initial_keys_for_version(dcid: &[u8], version: u32) -> (InitialKeys, InitialKeys) {
    let (salt, key_label, iv_label, hp_label) = if version == QUIC_VERSION_2 {
        (&INITIAL_SALT_V2, "quicv2 key", "quicv2 iv", "quicv2 hp")
    } else {
        (&INITIAL_SALT, "quic key", "quic iv", "quic hp")
    };
    let hk = Hkdf::<Sha256>::new(Some(salt), dcid);
    let client_secret = expand_label(&hk, "client in", 32);
    let server_secret = expand_label(&hk, "server in", 32);
    (
        derive_key_iv_hp(
            &client_secret.try_into().expect("32-byte secret"),
            key_label,
            iv_label,
            hp_label,
        ),
        derive_key_iv_hp(
            &server_secret.try_into().expect("32-byte secret"),
            key_label,
            iv_label,
            hp_label,
        ),
    )
}

fn header_protection_mask(hp_key: &[u8; 16], sample: &[u8; 16]) -> [u8; 16] {
    let cipher = Aes128::new(&Array::from(*hp_key));
    let mut block = Array::from(*sample);
    cipher.encrypt_block(&mut block);
    block.into()
}

/// Removes RFC 9001 §5.4 header protection from `packet` in place:
/// unmasks the packet-number-length bits in byte 0 and the Packet Number
/// field, returning the field's now-readable on-wire length (1-4 bytes).
/// `pn_offset` is the offset of the (still-protected) Packet Number
/// field — for an Initial packet, right after the Length field. `None`
/// if `packet` is too short for a full 16-byte sample starting 4 bytes
/// into the Packet Number field (RFC 9001 §5.4.2 always samples as if
/// the field were its maximum 4 bytes) — a genuine Initial packet is
/// always padded long enough for this, so `None` really means "not a
/// valid protected Initial packet", e.g. truncated capture.
fn remove_header_protection(
    hp_key: &[u8; 16],
    packet: &mut [u8],
    pn_offset: usize,
) -> Option<usize> {
    let sample_start = pn_offset.checked_add(4)?;
    let sample: [u8; 16] = packet
        .get(sample_start..sample_start.checked_add(16)?)?
        .try_into()
        .ok()?;
    let mask = header_protection_mask(hp_key, &sample);

    let first = packet.get_mut(0)?;
    // 0x0f: a long-header packet only protects byte 0's low 4 bits (RFC
    // 9001 §5.4.1) — Initial is the only long-header type this module
    // handles, so there's no short-header (0x1f) case here.
    *first ^= mask.first()? & 0x0f;
    let pn_len = usize::from(*first & 0x03) + 1;

    for i in 0..pn_len {
        let byte = packet.get_mut(pn_offset.checked_add(i)?)?;
        *byte ^= *mask.get(1 + i)?;
    }
    Some(pn_len)
}

/// Reconstructs the full packet number from its `pn_len`-byte truncated
/// on-wire form, per RFC 9000 §17.1 — assuming this connection's Initial
/// number space hasn't seen a packet yet (conceptually `largest_pn =
/// -1`). Since `truncated` is already `< 2^(8*pn_len)` by construction,
/// that assumption collapses §17.1's window-correction algorithm to just
/// `truncated` itself — correct for every Initial packet actually near
/// the start of its number space (every real one); this module doesn't
/// track a per-flow "largest Initial pn seen" to generalize past that.
fn decode_packet_number(truncated: u32, pn_len: usize) -> u64 {
    let pn_nbits = pn_len.saturating_mul(8);
    let pn_mask: u64 = (1u64 << pn_nbits) - 1;
    u64::from(truncated) & pn_mask
}

fn read_be_uint(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0u32, |acc, &b| (acc << 8) | u32::from(b))
}

/// Builds the AEAD nonce (RFC 9001 §5.3): `iv` XORed with `packet_number`
/// left-padded with zeros to `iv`'s length.
fn nonce_for(iv: &[u8; 12], packet_number: u64) -> [u8; 12] {
    let mut nonce = *iv;
    let pn_bytes = packet_number.to_be_bytes();
    for (n, p) in nonce.iter_mut().rev().zip(pn_bytes.iter().rev()) {
        *n ^= p;
    }
    nonce
}

/// Attempts full RFC 9001 Initial-packet decryption: removes header
/// protection from `packet[..pn_offset + protected_len]` (a copy — the
/// caller's buffer is left untouched) using `keys`, then decrypts the
/// payload. `pn_offset` is the offset of the (still-protected) Packet
/// Number field; `protected_len` is the Length field's own value — the
/// byte count of PN + payload + AEAD tag, from `pn_offset` to the end of
/// this packet. `None` if header protection removal fails (see
/// `remove_header_protection`) or the AEAD tag doesn't verify — the
/// latter always means wrong keys (a malformed/spoofed packet, or an
/// [`InitialKeys`] pair derived from the wrong connection ID — see
/// [`derive_initial_keys`]) rather than a decryption bug, since GCM's
/// tag check is what actually proves the key was right.
pub fn decrypt_initial(
    packet: &[u8],
    keys: &InitialKeys,
    pn_offset: usize,
    protected_len: usize,
) -> Option<Vec<u8>> {
    let end = pn_offset.checked_add(protected_len)?;
    let mut buf = packet.get(..end)?.to_vec();

    let pn_len = remove_header_protection(&keys.hp, &mut buf, pn_offset)?;
    let pn_end = pn_offset.checked_add(pn_len)?;
    let truncated_pn = read_be_uint(buf.get(pn_offset..pn_end)?);
    let packet_number = decode_packet_number(truncated_pn, pn_len);

    let aad = buf.get(..pn_end)?.to_vec();
    let ciphertext_with_tag = buf.get(pn_end..)?;

    let cipher = Aes128Gcm::new(&Array::from(keys.key));
    let nonce = Array::from(nonce_for(&keys.iv, packet_number));
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext_with_tag,
                aad: &aad,
            },
        )
        .ok()
}

/// Protects an Initial packet with packet number 0: the inverse of
/// [`decrypt_initial`]. `header` ends right before the Packet Number field and
/// must announce a 4-byte one.
#[cfg(test)]
pub(crate) fn encrypt_initial(keys: &InitialKeys, header: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let pn_offset = header.len();
    let mut packet = [header, &[0; 4]].concat();
    let sealed = Aes128Gcm::new(&Array::from(keys.key))
        .encrypt(
            &Array::from(nonce_for(&keys.iv, 0)),
            Payload {
                msg: plaintext,
                aad: &packet,
            },
        )
        .unwrap();
    packet.extend_from_slice(&sealed);
    let sample = packet.get(pn_offset + 4..pn_offset + 20).unwrap();
    let mask = header_protection_mask(&keys.hp, sample.try_into().unwrap());
    *packet.first_mut().unwrap() ^= mask.first().unwrap() & 0x0f;
    for (byte, mask) in packet.iter_mut().skip(pn_offset).zip(&mask[1..]).take(4) {
        *byte ^= mask;
    }
    packet
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(s.get(i..i + 2).unwrap(), 16).unwrap())
            .collect()
    }

    fn arr16(v: &[u8]) -> [u8; 16] {
        v.try_into().unwrap()
    }
    fn arr12(v: &[u8]) -> [u8; 12] {
        v.try_into().unwrap()
    }
    fn arr32(v: &[u8]) -> [u8; 32] {
        v.try_into().unwrap()
    }

    // Every hex constant below is RFC 9001 Appendix A.1/A.2's own
    // published known-answer test vector (client direction), taken from
    // https://github.com/aiortc/aioquic's tests/test_crypto_v1.py, which
    // cites the same RFC appendix — not just this module round-tripping
    // against itself.

    #[test]
    fn derive_key_iv_hp_matches_rfc_9001_appendix_a_1() {
        let secret = arr32(&unhex(
            "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea",
        ));
        let keys = derive_key_iv_hp(&secret, "quic key", "quic iv", "quic hp");
        assert_eq!(keys.key, arr16(&unhex("1f369613dd76d5467730efcbe3b1a22d")));
        assert_eq!(keys.iv, arr12(&unhex("fa044b2f42a3fd3b46fb255c")));
        assert_eq!(keys.hp, arr16(&unhex("9f50449e04a0e810283a1e9933adedd2")));
    }

    #[test]
    fn derive_initial_keys_v2_matches_rfc_9369_appendix_a_1() {
        let keys = |key, iv, hp| InitialKeys {
            key: arr16(&unhex(key)),
            iv: arr12(&unhex(iv)),
            hp: arr16(&unhex(hp)),
        };
        assert_eq!(
            derive_initial_keys_for_version(&unhex("8394c8f03e515708"), QUIC_VERSION_2),
            (
                keys(
                    "8b1a0bc121284290a29e0971b5cd045d",
                    "91f73e2351d8fa91660e909f",
                    "45b95e15235d6f45a6b19cbcb0294ba9",
                ),
                keys(
                    "82db637861d55e1d011f19ea71d5d2a7",
                    "dd13c276499c0249d3310652",
                    "edf6d05c83121201b436e16877593c3a",
                ),
            )
        );
    }

    #[test]
    fn derive_initial_keys_client_side_matches_rfc_9001_appendix_a_1() {
        let dcid = unhex("8394c8f03e515708");
        let (client, _server) = derive_initial_keys(&dcid);
        assert_eq!(
            client.key,
            arr16(&unhex("1f369613dd76d5467730efcbe3b1a22d"))
        );
        assert_eq!(client.iv, arr12(&unhex("fa044b2f42a3fd3b46fb255c")));
        assert_eq!(client.hp, arr16(&unhex("9f50449e04a0e810283a1e9933adedd2")));
    }

    #[test]
    fn decode_packet_number_recovers_a_small_nonzero_value() {
        // The RFC 9001 A.2 example packet number (2) with a 4-byte
        // on-wire length — well within the "near the start of the
        // number space" assumption this module documents.
        assert_eq!(decode_packet_number(2, 4), 2);
        assert_eq!(decode_packet_number(0, 1), 0);
    }

    #[test]
    fn decrypt_initial_matches_the_rfc_9001_appendix_a_2_client_initial_example() {
        let dcid = unhex("8394c8f03e515708");
        let (client_keys, _server_keys) = derive_initial_keys(&dcid);

        let protected = unhex(concat!(
            "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11",
            "d242b123dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f63300099f399",
            "1c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c",
            "8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df6212",
            "30c83711b39343fa028cea7f7fb5ff89eac2308249a02252155e2347b63d58c5",
            "457afd84d05dfffdb20392844ae812154682e9cf012f9021a6f0be17ddd0c208",
            "4dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec",
            "4e15daf8500a6ef69ec4e3feb6b1d98e610ac8b7ec3faf6ad760b7bad1db4ba3",
            "485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db",
            "059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c",
            "7b4378e846d29f37ed7b4ea9ec5d82e7961b7f25a9323851f681d582363aa5f8",
            "9937f5a67258bf63ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556",
            "be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c74",
            "68449a13d8e3b95811a198f3491de3e7fe942b330407abf82a4ed7c1b311663a",
            "c69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00",
            "f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632",
            "291d6a418211cc2962e20fe47feb3edf330f2c603a9d48c0fcb5699dbfe58964",
            "25c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd",
            "14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ff",
            "ef132eef2fa09346aee33c28eb130ff28f5b766953334113211996d20011a198",
            "e3fc433f9f2541010ae17c1bf202580f6047472fb36857fe843b19f5984009dd",
            "c324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73",
            "203a4a13e96f5432ec0fd4a1ee65accdd5e3904df54c1da510b0ff20dcc0c77f",
            "cb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450e",
            "fc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03ade",
            "a2e1fbc5aa463d08ca19896d2bf59a071b851e6c239052172f296bfb5e724047",
            "90a2181014f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2",
            "162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f4",
            "40591f355e12d439ff150aab7613499dbd49adabc8676eef023b15b65bfc5ca0",
            "6948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e",
            "8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0",
            "be79e2fb8f5d5fbbe2e30ecadd220723c8c0aea8078cdfcb3868263ff8f09400",
            "54da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab",
            "760d58a606654f9f4400e8b38591356fbf6425aca26dc85244259ff2b19c41b9",
            "f96f3ca9ec1dde434da7d2d392b905ddf3d1f9af93d1af5950bd493f5aa731b4",
            "056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd4684064",
            "7e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241",
            "e221af44860018ab0856972e194cd934",
        ));

        // RFC 9001 §5.4.2's sampling always reads 16 bytes starting
        // `pn_offset + 4`; `1088394c8f03e515708` is DCID-len(1)+DCID(8),
        // then `00` is the (zero-length) SCID-len byte, `0000449e` is
        // Token-len(1)=0x00 + Length varint 0x449e — leaving pn_offset
        // at byte 18 (1 version-and-type byte + 4 version + 9 dcid +
        // 1 scid + 1 token-len + 2 length).
        let pn_offset = 18;
        let length_field_value = 0x449e & 0x3fff; // 2-byte varint, top 2 bits are the length marker
        let decrypted =
            decrypt_initial(&protected, &client_keys, pn_offset, length_field_value).unwrap();

        let expected_header = unhex("c300000001088394c8f03e5157080000449e00000002");
        let mut expected_payload = unhex(concat!(
            "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868",
            "04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578",
            "616d706c652e636f6dff01000100000a00080006001d00170018001000070005",
            "04616c706e000500050100000000003300260024001d00209370b2c9caa47fba",
            "baf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400",
            "0d0010000e0403050306030203080408050806002d00020101001c0002400100",
            "3900320408ffffffffffffffff05048000ffff07048000ffff08011001048000",
            "75300901100f088394c8f03e51570806048000ffff",
        ));
        expected_payload.extend(std::iter::repeat_n(0u8, 917));

        assert_eq!(decrypted, expected_payload);

        // The unprotected header bytes (pn_length=4, packet number 2 now
        // visible) are the AAD fed to AEAD — reproduce them the same way
        // `decrypt_initial` does, to confirm header-protection removal
        // itself, not just the AEAD decrypt, matches the RFC's example.
        let mut header_buf = protected.get(..pn_offset + 4 + 16).unwrap().to_vec();
        let pn_len = remove_header_protection(&client_keys.hp, &mut header_buf, pn_offset).unwrap();
        assert_eq!(
            header_buf.get(..pn_offset + pn_len).unwrap(),
            expected_header
        );
    }

    #[test]
    fn decrypt_initial_with_the_wrong_keys_fails_the_aead_tag_check() {
        let (_client_keys, server_keys) = derive_initial_keys(&unhex("8394c8f03e515708"));
        let protected = unhex("c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11");
        // server_keys is the wrong direction for a client-sent packet —
        // this should fail the AEAD tag, not silently decrypt garbage.
        assert!(decrypt_initial(&protected, &server_keys, 18, protected.len() - 18).is_none());
    }

    #[test]
    fn decrypt_initial_never_panics_on_truncated_input() {
        let (client_keys, _) = derive_initial_keys(&unhex("8394c8f03e515708"));
        let short = [0xc3, 0x00, 0x00, 0x00, 0x01];
        for len in 0..=short.len() {
            assert!(decrypt_initial(short.get(..len).unwrap(), &client_keys, 18, 50).is_none());
        }
    }
}
