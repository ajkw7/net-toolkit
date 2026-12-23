//! Reticulum cryptographic primitives: identities, Ed25519 signatures,
//! X25519 ECDH, HKDF-SHA256 key derivation, and modified-Fernet `Token`
//! encryption (AES-256-CBC / AES-128-CBC + PKCS7 + HMAC-SHA256).

use crate::rns::{
    NAME_HASH_LEN, PRIVATE_KEY_LEN, PUBLIC_KEY_LEN, RnsError, RnsResult, SIGNATURE_LEN,
    TRUNCATED_HASH_LEN,
};
use aes::{Aes128, Aes256};
use cipher::array::Array;
use cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use sha2::{Digest, Sha256};
use std::path::Path;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

const AES_BLOCK_SIZE: usize = 16;
const HMAC_LEN: usize = 32;
const MIN_TOKEN_LEN: usize = AES_BLOCK_SIZE + AES_BLOCK_SIZE + HMAC_LEN;

/// An RNS public identity: `x25519_pub(32) || ed25519_pub(32)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicIdentity {
    /// Raw 32-byte X25519 public key bytes.
    pub x25519_pub: [u8; 32],
    /// Raw 32-byte Ed25519 public key bytes.
    pub ed25519_pub: [u8; 32],
}

impl PublicIdentity {
    /// Parses a 64-byte raw RNS public key (`x25519_pub || ed25519_pub`).
    pub fn from_bytes(bytes: &[u8]) -> RnsResult<Self> {
        if bytes.len() != PUBLIC_KEY_LEN {
            return Err(RnsError::Crypto(format!(
                "expected {PUBLIC_KEY_LEN}-byte public key, got {}",
                bytes.len()
            )));
        }
        let mut x25519_pub = [0u8; 32];
        let mut ed25519_pub = [0u8; 32];
        x25519_pub.copy_from_slice(
            bytes
                .get(..32)
                .ok_or_else(|| RnsError::Crypto("short x25519 key".into()))?,
        );
        ed25519_pub.copy_from_slice(
            bytes
                .get(32..64)
                .ok_or_else(|| RnsError::Crypto("short ed25519 key".into()))?,
        );
        Ok(Self {
            x25519_pub,
            ed25519_pub,
        })
    }

    /// Serializes this public key to 64 bytes (`x25519_pub || ed25519_pub`).
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        let mut out = [0u8; PUBLIC_KEY_LEN];
        if let Some(dst) = out.get_mut(..32) {
            dst.copy_from_slice(&self.x25519_pub);
        }
        if let Some(dst) = out.get_mut(32..64) {
            dst.copy_from_slice(&self.ed25519_pub);
        }
        out
    }

    /// Computes the 16-byte truncated SHA-256 hash of this public identity.
    pub fn identity_hash(&self) -> [u8; TRUNCATED_HASH_LEN] {
        truncated_hash(&self.to_bytes())
    }

    /// Computes the 16-byte lowercase-hex identity hash string.
    pub fn identity_hash_hex(&self) -> String {
        hex_encode(&self.identity_hash())
    }

    /// Verifies an Ed25519 signature over `message`.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> RnsResult<()> {
        if signature.len() != SIGNATURE_LEN {
            return Err(RnsError::Crypto("invalid signature length".into()));
        }
        let key = UnparsedPublicKey::new(&ED25519, &self.ed25519_pub);
        key.verify(message, signature)
            .map_err(|_| RnsError::Crypto("Ed25519 signature verification failed".into()))
    }
}

/// An RNS private identity: `x25519_secret(32) || ed25519_seed(32)`.
///
/// Key material is zeroized automatically when dropped.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Identity {
    x25519_secret: [u8; 32],
    ed25519_seed: [u8; 32],
    #[zeroize(skip)]
    public: PublicIdentity,
}

impl Identity {
    /// Generates a fresh random identity using the OS CSPRNG.
    pub fn generate() -> RnsResult<Self> {
        let mut raw = [0u8; PRIVATE_KEY_LEN];
        fill_random(&mut raw)?;
        let identity = Self::from_private_bytes(&raw);
        raw.zeroize();
        identity
    }

    /// Constructs an identity from the exact 64-byte raw private key format
    /// (`x25519_secret(32) || ed25519_seed(32)`).
    pub fn from_private_bytes(bytes: &[u8]) -> RnsResult<Self> {
        if bytes.len() != PRIVATE_KEY_LEN {
            return Err(RnsError::Crypto(format!(
                "expected {PRIVATE_KEY_LEN}-byte private key, got {}",
                bytes.len()
            )));
        }
        let mut x25519_secret = [0u8; 32];
        let mut ed25519_seed = [0u8; 32];
        x25519_secret.copy_from_slice(
            bytes
                .get(..32)
                .ok_or_else(|| RnsError::Crypto("short x25519 secret".into()))?,
        );
        ed25519_seed.copy_from_slice(
            bytes
                .get(32..64)
                .ok_or_else(|| RnsError::Crypto("short ed25519 seed".into()))?,
        );

        let x_secret = X25519StaticSecret::from(x25519_secret);
        let x25519_pub = X25519PublicKey::from(&x_secret).to_bytes();

        let ed_key = Ed25519KeyPair::from_seed_unchecked(&ed25519_seed)
            .map_err(|_| RnsError::Crypto("invalid Ed25519 seed".into()))?;
        let mut ed25519_pub = [0u8; 32];
        ed25519_pub.copy_from_slice(ed_key.public_key().as_ref());

        Ok(Self {
            x25519_secret,
            ed25519_seed,
            public: PublicIdentity {
                x25519_pub,
                ed25519_pub,
            },
        })
    }

    /// Serializes the raw 64-byte private key (`x25519_secret || ed25519_seed`).
    pub fn to_private_bytes(&self) -> [u8; PRIVATE_KEY_LEN] {
        let mut out = [0u8; PRIVATE_KEY_LEN];
        if let Some(dst) = out.get_mut(..32) {
            dst.copy_from_slice(&self.x25519_secret);
        }
        if let Some(dst) = out.get_mut(32..64) {
            dst.copy_from_slice(&self.ed25519_seed);
        }
        out
    }

    /// Loads an existing 64-byte identity file from `path`, or creates and
    /// writes a new one with `0o600` POSIX permissions if absent.
    pub fn load_or_create(path: &Path) -> RnsResult<Self> {
        if path.exists() {
            let mut bytes = std::fs::read(path)?;
            let identity = Self::from_private_bytes(&bytes);
            bytes.zeroize();
            return identity;
        }
        let identity = Self::generate()?;
        identity.save_to_file(path)?;
        Ok(identity)
    }

    /// Writes the raw 64-byte private key atomically to `path`.
    pub fn save_to_file(&self, path: &Path) -> RnsResult<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let mut raw = self.to_private_bytes();
        let tmp_name = format!(
            ".{}.{}.tmp",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("identity"),
            std::process::id()
        );
        let tmp_path = path.with_file_name(tmp_name);
        let write_res = write_private_file(&tmp_path, &raw);
        raw.zeroize();
        write_res?;
        if let Err(err) = std::fs::rename(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(RnsError::Io(err));
        }
        Ok(())
    }

    /// Returns the public half of this identity.
    pub fn public_identity(&self) -> &PublicIdentity {
        &self.public
    }

    /// Returns the 16-byte truncated SHA-256 identity hash.
    pub fn identity_hash(&self) -> [u8; TRUNCATED_HASH_LEN] {
        self.public.identity_hash()
    }

    /// Signs `message` with this identity's Ed25519 key.
    pub fn sign(&self, message: &[u8]) -> RnsResult<[u8; SIGNATURE_LEN]> {
        let ed_key = Ed25519KeyPair::from_seed_unchecked(&self.ed25519_seed)
            .map_err(|_| RnsError::Crypto("invalid Ed25519 seed".into()))?;
        let sig = ed_key.sign(message);
        let mut out = [0u8; SIGNATURE_LEN];
        out.copy_from_slice(sig.as_ref());
        Ok(out)
    }

    /// Performs X25519 Diffie-Hellman key agreement with `peer_x25519_pub`.
    pub fn x25519_exchange(&self, peer_x25519_pub: &[u8; 32]) -> [u8; 32] {
        let secret = X25519StaticSecret::from(self.x25519_secret);
        let peer = X25519PublicKey::from(*peer_x25519_pub);
        secret.diffie_hellman(&peer).to_bytes()
    }
}

/// Derived symmetric key for RNS modified-Fernet `Token` operations.
///
/// Holds either 32 bytes (AES-128-CBC + 16-byte HMAC key) or 64 bytes
/// (AES-256-CBC + 32-byte HMAC key).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub enum TokenKey {
    /// 32-byte key: `signing_key(16) || encryption_key(16)`.
    Aes128([u8; 32]),
    /// 64-byte key: `signing_key(32) || encryption_key(32)`.
    Aes256([u8; 64]),
}

impl TokenKey {
    /// Constructs a `TokenKey` from a 32- or 64-byte slice.
    pub fn from_bytes(bytes: &[u8]) -> RnsResult<Self> {
        match bytes.len() {
            32 => {
                let mut key = [0u8; 32];
                key.copy_from_slice(bytes);
                Ok(Self::Aes128(key))
            }
            64 => {
                let mut key = [0u8; 64];
                key.copy_from_slice(bytes);
                Ok(Self::Aes256(key))
            }
            n => Err(RnsError::Crypto(format!(
                "invalid TokenKey length {n}; expected 32 or 64"
            ))),
        }
    }

    /// Derives a 64-byte AES-256 `TokenKey` using HKDF-SHA256.
    pub fn derive_hkdf_aes256(shared_secret: &[u8], salt: &[u8], info: &[u8]) -> RnsResult<Self> {
        let hk = Hkdf::<Sha256>::new(Some(salt), shared_secret);
        let mut okm = [0u8; 64];
        hk.expand(info, &mut okm)
            .map_err(|_| RnsError::Crypto("HKDF-SHA256 expand failed".into()))?;
        let key = Self::Aes256(okm);
        okm.zeroize();
        Ok(key)
    }

    /// Derives a 32-byte AES-128 `TokenKey` using HKDF-SHA256.
    pub fn derive_hkdf_aes128(shared_secret: &[u8], salt: &[u8], info: &[u8]) -> RnsResult<Self> {
        let hk = Hkdf::<Sha256>::new(Some(salt), shared_secret);
        let mut okm = [0u8; 32];
        hk.expand(info, &mut okm)
            .map_err(|_| RnsError::Crypto("HKDF-SHA256 expand failed".into()))?;
        let key = Self::Aes128(okm);
        okm.zeroize();
        Ok(key)
    }

    fn signing_and_encryption(&self) -> (&[u8], &[u8]) {
        match self {
            Self::Aes128(k) => (k.get(..16).unwrap_or(&[]), k.get(16..32).unwrap_or(&[])),
            Self::Aes256(k) => (k.get(..32).unwrap_or(&[]), k.get(32..64).unwrap_or(&[])),
        }
    }
}

/// RNS modified-Fernet authenticated encryption:
/// `IV(16) || AES-CBC(PKCS7(plaintext)) || HMAC-SHA256(IV || ciphertext)`.
pub struct Token;

impl Token {
    /// Encrypts `plaintext` with a fresh random IV using `key`.
    pub fn encrypt(key: &TokenKey, plaintext: &[u8]) -> RnsResult<Vec<u8>> {
        let mut iv = [0u8; AES_BLOCK_SIZE];
        fill_random(&mut iv)?;
        Self::encrypt_with_iv(key, plaintext, &iv)
    }

    /// Encrypts `plaintext` using an explicit 16-byte `iv` (useful for deterministic tests).
    pub fn encrypt_with_iv(
        key: &TokenKey,
        plaintext: &[u8],
        iv: &[u8; AES_BLOCK_SIZE],
    ) -> RnsResult<Vec<u8>> {
        let (signing_key, encryption_key) = key.signing_and_encryption();
        let mut buf = pkcs7_pad(plaintext);
        match key {
            TokenKey::Aes128(_) => cbc_encrypt_aes128(encryption_key, iv, &mut buf)?,
            TokenKey::Aes256(_) => cbc_encrypt_aes256(encryption_key, iv, &mut buf)?,
        }

        let mut out = Vec::with_capacity(AES_BLOCK_SIZE + buf.len() + HMAC_LEN);
        out.extend_from_slice(iv);
        out.extend_from_slice(&buf);
        let mac = compute_hmac(signing_key, &out)?;
        out.extend_from_slice(&mac);
        Ok(out)
    }

    /// Verifies HMAC-SHA256 in constant time, then decrypts and unpads `token`.
    pub fn decrypt(key: &TokenKey, token: &[u8]) -> RnsResult<Vec<u8>> {
        if token.len() < MIN_TOKEN_LEN {
            return Err(RnsError::Crypto("token too short".into()));
        }
        let signed_len = token.len() - HMAC_LEN;
        let signed_part = token
            .get(..signed_len)
            .ok_or_else(|| RnsError::Crypto("token slice failed".into()))?;
        let provided_mac = token
            .get(signed_len..)
            .ok_or_else(|| RnsError::Crypto("token mac slice failed".into()))?;

        let (signing_key, encryption_key) = key.signing_and_encryption();
        verify_hmac(signing_key, signed_part, provided_mac)?;

        let iv_slice = signed_part
            .get(..AES_BLOCK_SIZE)
            .ok_or_else(|| RnsError::Crypto("missing token IV".into()))?;
        let mut iv = [0u8; AES_BLOCK_SIZE];
        iv.copy_from_slice(iv_slice);

        let ct = signed_part
            .get(AES_BLOCK_SIZE..)
            .ok_or_else(|| RnsError::Crypto("missing token ciphertext".into()))?;
        if ct.is_empty() || !ct.len().is_multiple_of(AES_BLOCK_SIZE) {
            return Err(RnsError::Crypto("ciphertext is not block-aligned".into()));
        }

        let mut pt = ct.to_vec();
        match key {
            TokenKey::Aes128(_) => cbc_decrypt_aes128(encryption_key, &iv, &mut pt)?,
            TokenKey::Aes256(_) => cbc_decrypt_aes256(encryption_key, &iv, &mut pt)?,
        }
        pkcs7_unpad(&mut pt)?;
        Ok(pt)
    }
}

/// Computes `SHA-256(data)`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Computes the 16-byte truncated SHA-256 hash used throughout RNS.
pub fn truncated_hash(data: &[u8]) -> [u8; TRUNCATED_HASH_LEN] {
    let digest = sha256(data);
    let mut out = [0u8; TRUNCATED_HASH_LEN];
    if let Some(src) = digest.get(..TRUNCATED_HASH_LEN) {
        out.copy_from_slice(src);
    }
    out
}

/// Computes the 10-byte RNS destination `name_hash`.
pub fn name_hash(app_name: &str, aspects: &[&str]) -> [u8; NAME_HASH_LEN] {
    let mut full_name = app_name.to_string();
    for aspect in aspects {
        full_name.push('.');
        full_name.push_str(aspect);
    }
    let digest = sha256(full_name.as_bytes());
    let mut out = [0u8; NAME_HASH_LEN];
    if let Some(src) = digest.get(..NAME_HASH_LEN) {
        out.copy_from_slice(src);
    }
    out
}

/// Computes the 16-byte RNS `destination_hash` for `(app_name, aspects, identity_hash)`.
pub fn destination_hash(
    app_name: &str,
    aspects: &[&str],
    identity_hash: &[u8; TRUNCATED_HASH_LEN],
) -> [u8; TRUNCATED_HASH_LEN] {
    let nh = name_hash(app_name, aspects);
    let mut material = [0u8; NAME_HASH_LEN + TRUNCATED_HASH_LEN];
    if let Some(dst) = material.get_mut(..NAME_HASH_LEN) {
        dst.copy_from_slice(&nh);
    }
    if let Some(dst) = material.get_mut(NAME_HASH_LEN..) {
        dst.copy_from_slice(identity_hash);
    }
    truncated_hash(&material)
}

/// Fills `buf` with cryptographically secure random bytes.
pub fn fill_random(buf: &mut [u8]) -> RnsResult<()> {
    use ring::rand::{SecureRandom, SystemRandom};
    SystemRandom::new()
        .fill(buf)
        .map_err(|_| RnsError::Crypto("OS CSPRNG failed".into()))
}

/// Encodes bytes as lowercase hexadecimal.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0f);
        if let (Some(&hc), Some(&lc)) = (HEX.get(hi), HEX.get(lo)) {
            out.push(char::from(hc));
            out.push(char::from(lc));
        }
    }
    out
}

/// Decodes a hexadecimal string into raw bytes.
pub fn hex_decode(hex: &str) -> RnsResult<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return Err(RnsError::Wire("odd-length hex string".into()));
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let pairs = bytes.len() / 2;
    for i in 0..pairs {
        let hi = bytes.get(i * 2).copied().and_then(hex_val);
        let lo = bytes.get(i * 2 + 1).copied().and_then(hex_val);
        match (hi, lo) {
            (Some(h), Some(l)) => out.push((h << 4) | l),
            _ => return Err(RnsError::Wire("invalid hex character".into())),
        }
    }
    Ok(out)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn compute_hmac(key: &[u8], data: &[u8]) -> RnsResult<[u8; HMAC_LEN]> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key)
        .map_err(|_| RnsError::Crypto("invalid HMAC key length".into()))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().into())
}

fn verify_hmac(key: &[u8], data: &[u8], expected: &[u8]) -> RnsResult<()> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key)
        .map_err(|_| RnsError::Crypto("invalid HMAC key length".into()))?;
    mac.update(data);
    mac.verify_slice(expected)
        .map_err(|_| RnsError::Crypto("token HMAC verification failed".into()))
}

fn pkcs7_pad(plaintext: &[u8]) -> Vec<u8> {
    let rem = plaintext.len() % AES_BLOCK_SIZE;
    let pad_len = AES_BLOCK_SIZE - rem;
    let mut out = Vec::with_capacity(plaintext.len() + pad_len);
    out.extend_from_slice(plaintext);
    out.resize(plaintext.len() + pad_len, pad_len as u8);
    out
}

fn pkcs7_unpad(buf: &mut Vec<u8>) -> RnsResult<()> {
    let Some(&last) = buf.last() else {
        return Err(RnsError::Crypto("empty plaintext after decrypt".into()));
    };
    let pad_len = usize::from(last);
    if pad_len == 0 || pad_len > AES_BLOCK_SIZE || pad_len > buf.len() {
        return Err(RnsError::Crypto("invalid PKCS7 padding length".into()));
    }
    let start = buf.len() - pad_len;
    let pad_slice = buf
        .get(start..)
        .ok_or_else(|| RnsError::Crypto("invalid PKCS7 slice".into()))?;
    let mut diff: u8 = 0;
    for &b in pad_slice {
        diff |= b ^ last;
    }
    if diff != 0 {
        return Err(RnsError::Crypto("invalid PKCS7 padding bytes".into()));
    }
    buf.truncate(start);
    Ok(())
}

fn xor_block(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d ^= *s;
    }
}

fn cbc_encrypt_aes128(key: &[u8], iv: &[u8; 16], data: &mut [u8]) -> RnsResult<()> {
    let cipher = Aes128::new_from_slice(key)
        .map_err(|_| RnsError::Crypto("invalid AES-128 key length".into()))?;
    let mut prev = *iv;
    for chunk in data.as_chunks_mut::<AES_BLOCK_SIZE>().0 {
        xor_block(chunk, &prev);
        let mut block = Array::default();
        block.copy_from_slice(chunk);
        cipher.encrypt_block(&mut block);
        chunk.copy_from_slice(&block);
        prev.copy_from_slice(chunk);
    }
    Ok(())
}

fn cbc_decrypt_aes128(key: &[u8], iv: &[u8; 16], data: &mut [u8]) -> RnsResult<()> {
    let cipher = Aes128::new_from_slice(key)
        .map_err(|_| RnsError::Crypto("invalid AES-128 key length".into()))?;
    let mut prev = *iv;
    let mut next_prev = [0u8; AES_BLOCK_SIZE];
    for chunk in data.as_chunks_mut::<AES_BLOCK_SIZE>().0 {
        next_prev.copy_from_slice(chunk);
        let mut block = Array::default();
        block.copy_from_slice(chunk);
        cipher.decrypt_block(&mut block);
        chunk.copy_from_slice(&block);
        xor_block(chunk, &prev);
        prev = next_prev;
    }
    Ok(())
}

fn cbc_encrypt_aes256(key: &[u8], iv: &[u8; 16], data: &mut [u8]) -> RnsResult<()> {
    let cipher = Aes256::new_from_slice(key)
        .map_err(|_| RnsError::Crypto("invalid AES-256 key length".into()))?;
    let mut prev = *iv;
    for chunk in data.as_chunks_mut::<AES_BLOCK_SIZE>().0 {
        xor_block(chunk, &prev);
        let mut block = Array::default();
        block.copy_from_slice(chunk);
        cipher.encrypt_block(&mut block);
        chunk.copy_from_slice(&block);
        prev.copy_from_slice(chunk);
    }
    Ok(())
}

fn cbc_decrypt_aes256(key: &[u8], iv: &[u8; 16], data: &mut [u8]) -> RnsResult<()> {
    let cipher = Aes256::new_from_slice(key)
        .map_err(|_| RnsError::Crypto("invalid AES-256 key length".into()))?;
    let mut prev = *iv;
    let mut next_prev = [0u8; AES_BLOCK_SIZE];
    for chunk in data.as_chunks_mut::<AES_BLOCK_SIZE>().0 {
        next_prev.copy_from_slice(chunk);
        let mut block = Array::default();
        block.copy_from_slice(chunk);
        cipher.decrypt_block(&mut block);
        chunk.copy_from_slice(&block);
        xor_block(chunk, &prev);
        prev = next_prev;
    }
    Ok(())
}

fn write_private_file(path: &Path, data: &[u8]) -> RnsResult<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(data)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_round_trip_and_sign_verify() {
        let id = Identity::generate().unwrap();
        let raw = id.to_private_bytes();
        let restored = Identity::from_private_bytes(&raw).unwrap();
        assert_eq!(id.identity_hash(), restored.identity_hash());
        assert_eq!(
            id.public_identity().to_bytes(),
            restored.public_identity().to_bytes()
        );

        let sig = id.sign(b"reticulum").unwrap();
        restored
            .public_identity()
            .verify(b"reticulum", &sig)
            .unwrap();
        assert!(
            restored
                .public_identity()
                .verify(b"tampered", &sig)
                .is_err()
        );
    }

    #[test]
    fn token_aes256_and_aes128_round_trip_and_tamper_rejected() {
        let key256 = TokenKey::derive_hkdf_aes256(b"shared", b"salt", b"info").unwrap();
        let key128 = TokenKey::derive_hkdf_aes128(b"shared", b"salt", b"info").unwrap();

        for msg in [
            &b""[..],
            b"a",
            b"0123456789abcdef",
            b"hello reticulum mesh!",
        ] {
            let ct256 = Token::encrypt(&key256, msg).unwrap();
            assert_eq!(Token::decrypt(&key256, &ct256).unwrap(), msg);

            let ct128 = Token::encrypt(&key128, msg).unwrap();
            assert_eq!(Token::decrypt(&key128, &ct128).unwrap(), msg);

            let mut tampered = ct256.clone();
            if let Some(last) = tampered.last_mut() {
                *last ^= 0x01;
            }
            assert!(Token::decrypt(&key256, &tampered).is_err());
        }
    }

    #[test]
    fn destination_hash_is_deterministic() {
        let id = Identity::generate().unwrap();
        let nh = name_hash("net_file_transfer", &["transfer"]);
        assert_eq!(nh.len(), NAME_HASH_LEN);
        let d1 = destination_hash("net_file_transfer", &["transfer"], &id.identity_hash());
        let d2 = destination_hash("net_file_transfer", &["transfer"], &id.identity_hash());
        assert_eq!(d1, d2);
    }

    #[test]
    fn identity_load_or_create_persists_64_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity");
        let id1 = Identity::load_or_create(&path).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 64);
        let id2 = Identity::load_or_create(&path).unwrap();
        assert_eq!(id1.identity_hash(), id2.identity_hash());
    }
}
