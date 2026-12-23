//! DNSSEC validation (RFC 4033-4035, 5155, 6840) using `ring`.
//!
//! [`crate::Resolver`] does this in [`DnssecMode::Validate`]: starting at a
//! trust anchor it fetches the `DS` and `DNSKEY` records of each zone down to
//! the one that signed the answer, and accepts the answer only if every step
//! is signed, or if a zone on the way is proven to be unsigned.

mod denial;
mod name;
#[cfg(test)]
pub(crate) mod tests;
mod validate;

use crate::message::DnsRecord;
use name::DnsName;
use net_dns::{Class, Type};
use ring::{digest, signature};
use std::collections::HashMap;
use std::time::Duration;

pub(crate) use validate::{Validator, ZoneCache};

/// Controls how DNSSEC is requested and validated for a query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DnssecMode {
    /// Do not request DNSSEC records or inspect the `AD` bit.
    #[default]
    Disabled,
    /// Set the EDNS0 `DO` / `AD` bits and trust the upstream resolver's `AD`
    /// flag without performing local cryptographic verification.
    AdFlagOnly,
    /// Set the EDNS0 `DO` and `CD` bits and cryptographically validate
    /// signatures locally against configured trust anchors.
    Validate,
}

/// Outcome of DNSSEC evaluation for a [`crate::DnsResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum DnssecStatus {
    /// DNSSEC validation was not performed.
    #[default]
    Unchecked,
    /// Validated as authentic (`AD` flag in `AdFlagOnly` mode, or full local
    /// chain verification in `Validate` mode).
    Secure,
    /// Not protected by DNSSEC. In `Validate` mode this is proven: a signed
    /// parent zone says that the zone is unsigned, or it is signed only in
    /// ways that aren't supported.
    Insecure,
    /// Validation failed for the given reason. `Resolver` never returns
    /// such a response; it fails with `ResolverError::DnssecFailed`.
    Bogus(String),
}

/// A DNSSEC DS-format trust anchor (RFC 4034 §5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustAnchor {
    /// Anchor zone name (lowercase, no trailing dot; `""` for root).
    pub zone: String,
    /// RFC 4034 Appendix B key tag.
    pub key_tag: u16,
    /// DNSSEC algorithm number (e.g. 8 = RSASHA256, 13 = ECDSA-P256, 15 = Ed25519).
    pub algorithm: u8,
    /// DS digest type (2 = SHA-256, 4 = SHA-384).
    pub digest_type: u8,
    /// Expected digest bytes.
    pub digest: Vec<u8>,
}

/// IANA Root Zone Trust Anchors (KSK-2017 tag `20326` and KSK-2024 tag `38696`).
pub fn iana_root_trust_anchors() -> Vec<TrustAnchor> {
    vec![
        TrustAnchor {
            zone: String::new(),
            key_tag: 20326,
            algorithm: 8,
            digest_type: 2,
            digest: vec![
                0xE0, 0x6D, 0x44, 0xB8, 0x0B, 0x8F, 0x1D, 0x39, 0xA9, 0x5C, 0x0B, 0x0D, 0x7C, 0x65,
                0xD0, 0x84, 0x58, 0xE8, 0x80, 0x40, 0x9B, 0xBC, 0x68, 0x34, 0x57, 0x10, 0x42, 0x37,
                0xC7, 0xF8, 0xEC, 0x8D,
            ],
        },
        TrustAnchor {
            zone: String::new(),
            key_tag: 38696,
            algorithm: 8,
            digest_type: 2,
            digest: vec![
                0x68, 0x3D, 0x2D, 0x0A, 0xCB, 0x8C, 0x9B, 0x71, 0x2A, 0x19, 0x48, 0xB2, 0x7F, 0x74,
                0x12, 0x19, 0x29, 0x8D, 0x0A, 0x45, 0x0D, 0x61, 0x2C, 0x48, 0x3A, 0xF4, 0x44, 0xA4,
                0xC0, 0xFB, 0x2B, 0x16,
            ],
        },
    ]
}

/// Bounds the work one validation may cause. A server can make it expensive
/// on purpose (CVE-2023-50387, CVE-2023-50868); past a limit it fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidationLimits {
    /// Most additional queries, for `DS` and `DNSKEY` records and the
    /// targets of aliases.
    pub max_queries: u32,
    /// Most signatures and key digests checked.
    pub max_crypto_checks: u32,
    /// Longest time for one upstream to supply everything needed.
    pub timeout: Duration,
}

impl Default for ValidationLimits {
    fn default() -> Self {
        Self {
            max_queries: 64,
            max_crypto_checks: 128,
            timeout: Duration::from_secs(20),
        }
    }
}

/// Computes the RFC 4034 Appendix B key tag for a DNSKEY record.
pub fn compute_key_tag(flags: u16, protocol: u8, algorithm: u8, public_key: &[u8]) -> u16 {
    let mut rdata = Vec::with_capacity(4 + public_key.len());
    rdata.extend_from_slice(&flags.to_be_bytes());
    rdata.push(protocol);
    rdata.push(algorithm);
    rdata.extend_from_slice(public_key);

    if algorithm == 1 {
        // RFC 4034 Appendix B.1 special case for RSAMD5.
        let len = rdata.len();
        if len >= 3 {
            let hi = u16::from(*rdata.get(len - 3).unwrap_or(&0));
            let lo = u16::from(*rdata.get(len - 2).unwrap_or(&0));
            return (hi << 8) | lo;
        }
        return 0;
    }

    let mut ac: u32 = 0;
    for (i, &byte) in rdata.iter().enumerate() {
        if i & 1 == 1 {
            ac = ac.wrapping_add(u32::from(byte));
        } else {
            ac = ac.wrapping_add(u32::from(byte) << 8);
        }
    }
    ac = ac.wrapping_add((ac >> 16) & 0xFFFF);
    (ac & 0xFFFF) as u16
}

/// Checks RFC 1982 serial number arithmetic: returns `true` if `a <= b`.
fn serial_le(a: u32, b: u32) -> bool {
    a == b || b.wrapping_sub(a) < 0x8000_0000
}

/// Whether signatures of this DNSSEC algorithm can be verified: RSA with
/// SHA-256 or SHA-512, ECDSA P-256 and P-384, and Ed25519. (RSA with SHA-1
/// is deprecated by RFC 9905.)
fn is_supported_algorithm(algorithm: u8) -> bool {
    matches!(algorithm, 8 | 10 | 13 | 14 | 15)
}

const DIGEST_SHA1: u8 = 1;
const DIGEST_SHA256: u8 = 2;
const DIGEST_SHA384: u8 = 4;

/// A `DS` record, or a trust anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Ds {
    key_tag: u16,
    algorithm: u8,
    digest_type: u8,
    digest: Vec<u8>,
}

impl Ds {
    fn parse(rdata: &[u8]) -> Option<Self> {
        let (&[tag_hi, tag_lo, algorithm, digest_type], digest) = rdata.split_first_chunk()?;
        Some(Self {
            key_tag: u16::from_be_bytes([tag_hi, tag_lo]),
            algorithm,
            digest_type,
            digest: digest.to_vec(),
        })
    }

    /// The records that can be used. None means the zone counts as unsigned
    /// (RFC 4035 §5.2). SHA-1 digests are ignored next to better ones, so
    /// that they can't be used to weaken them (RFC 4509 §3).
    fn usable(records: Vec<Self>) -> Vec<Self> {
        let mut usable: Vec<_> = records
            .into_iter()
            .filter(|ds| {
                is_supported_algorithm(ds.algorithm)
                    && matches!(ds.digest_type, DIGEST_SHA1 | DIGEST_SHA256 | DIGEST_SHA384)
            })
            .collect();
        if usable.iter().any(|ds| ds.digest_type != DIGEST_SHA1) {
            usable.retain(|ds| ds.digest_type != DIGEST_SHA1);
        }
        usable
    }

    /// Whether this is the digest of `key` in `zone` (RFC 4034 §5.1.4).
    fn matches(&self, zone: &DnsName, key: &Key) -> bool {
        let algorithm = match self.digest_type {
            DIGEST_SHA1 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
            DIGEST_SHA256 => &digest::SHA256,
            DIGEST_SHA384 => &digest::SHA384,
            _ => return false,
        };
        let mut context = digest::Context::new(algorithm);
        context.update(zone.wire());
        context.update(&key.rdata);
        context.finish().as_ref() == self.digest
    }
}

/// A `DNSKEY` record that may sign data of its zone.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Key {
    algorithm: u8,
    tag: u16,
    rdata: Vec<u8>,
}

impl Key {
    const ZONE_KEY: u16 = 0x0100;
    const REVOKED: u16 = 0x0080;

    /// `None` for keys that must not be used (RFC 4034 §2.1, RFC 5011 §2.1)
    /// or can't be.
    fn parse(rdata: &[u8]) -> Option<Self> {
        let (&[flags_hi, flags_lo, protocol, algorithm], public) = rdata.split_first_chunk()?;
        let flags = u16::from_be_bytes([flags_hi, flags_lo]);
        let usable = flags & Self::ZONE_KEY != 0
            && flags & Self::REVOKED == 0
            && protocol == 3
            && is_supported_algorithm(algorithm);
        usable.then(|| Self {
            algorithm,
            tag: compute_key_tag(flags, protocol, algorithm, public),
            rdata: rdata.to_vec(),
        })
    }

    fn public_key(&self) -> &[u8] {
        self.rdata.get(4..).unwrap_or(&[])
    }
}

/// An `RRSIG` record (RFC 4034 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Rrsig {
    covered: u16,
    algorithm: u8,
    labels: u8,
    original_ttl: u32,
    expiration: u32,
    inception: u32,
    key_tag: u16,
    signer: DnsName,
    /// Everything before the signature, which is signed as well.
    header: Vec<u8>,
    signature: Vec<u8>,
}

impl Rrsig {
    fn parse(rdata: &[u8]) -> Option<Self> {
        const FIXED: usize = 18;
        let u16_at = |at: usize| {
            let bytes = rdata.get(at..at + 2)?.try_into().ok()?;
            Some(u16::from_be_bytes(bytes))
        };
        let u32_at = |at: usize| {
            let bytes = rdata.get(at..at + 4)?.try_into().ok()?;
            Some(u32::from_be_bytes(bytes))
        };
        let (signer, signer_len) = DnsName::from_wire(rdata.get(FIXED..)?)?;
        let (header, signature) = rdata.split_at_checked(FIXED + signer_len)?;
        Some(Self {
            covered: u16_at(0)?,
            algorithm: *rdata.get(2)?,
            labels: *rdata.get(3)?,
            original_ttl: u32_at(4)?,
            expiration: u32_at(8)?,
            inception: u32_at(12)?,
            key_tag: u16_at(16)?,
            signer,
            header: header.to_vec(),
            signature: signature.to_vec(),
        })
    }
}

/// All records of one name and type, with the signatures over them.
#[derive(Debug, Clone)]
struct RrSet<'a> {
    owner: DnsName,
    rtype: u16,
    records: Vec<&'a DnsRecord>,
    signatures: Vec<Rrsig>,
    signature_records: Vec<&'a DnsRecord>,
}

impl<'a> RrSet<'a> {
    /// Sorts the records of a message section into sets.
    fn group(section: &'a [DnsRecord]) -> Vec<Self> {
        let mut sets: Vec<Self> = Vec::new();
        let mut index: HashMap<(DnsName, u16), usize> = HashMap::new();
        let mut signatures = Vec::new();
        for record in section.iter().filter(|r| r.cls == Class::IN.0) {
            let Some((owner, _)) = DnsName::from_wire(&record.owner_wire) else {
                continue;
            };
            if record.rtype == Type::RRSIG.0 {
                if let Some(rrsig) = Rrsig::parse(&record.canonical_rdata) {
                    signatures.push((owner, rrsig, record));
                }
                continue;
            }
            let at = *index
                .entry((owner.clone(), record.rtype))
                .or_insert_with(|| {
                    sets.push(Self {
                        owner,
                        rtype: record.rtype,
                        records: Vec::new(),
                        signatures: Vec::new(),
                        signature_records: Vec::new(),
                    });
                    sets.len() - 1
                });
            if let Some(set) = sets.get_mut(at) {
                set.records.push(record);
            }
        }
        for (owner, rrsig, record) in signatures {
            let at = index.get(&(owner, rrsig.covered));
            if let Some(set) = at.and_then(|&at| sets.get_mut(at)) {
                set.signatures.push(rrsig);
                set.signature_records.push(record);
            }
        }
        sets
    }

    /// Checks everything about `rrsig` except the signature itself
    /// (RFC 4035 §5.3.1). Returns the name the set was signed under, which
    /// is a wildcard if the owner was synthesized from one.
    fn check_metadata(&self, rrsig: &Rrsig, now: u32) -> Result<DnsName, String> {
        if !self.owner.is_at_or_below(&rrsig.signer) {
            return Err(format!("signer {} is not above it", rrsig.signer));
        }
        if !serial_le(rrsig.inception, now) {
            return Err("the signature is not valid yet".to_string());
        }
        if !serial_le(now, rrsig.expiration) {
            return Err("the signature has expired".to_string());
        }
        let labels = usize::from(rrsig.labels);
        // A leading "*" isn't counted (RFC 4034 §3.1.3).
        let own_labels = self.owner.label_count() - usize::from(self.owner.is_wildcard());
        if labels > own_labels || labels < rrsig.signer.label_count() {
            return Err("the signature has an impossible label count".to_string());
        }
        if labels == own_labels {
            return Ok(self.owner.clone());
        }
        self.owner
            .suffix(labels)
            .wildcard_child()
            .ok_or_else(|| "the wildcard name is too long".to_string())
    }

    /// What `rrsig` signs (RFC 4034 §3.1.8.1), in canonical form and order.
    fn signed_data(&self, rrsig: &Rrsig, signed_owner: &DnsName) -> Result<Vec<u8>, String> {
        let mut rdatas: Vec<&[u8]> = self
            .records
            .iter()
            .map(|r| r.canonical_rdata.as_slice())
            .collect();
        rdatas.sort_unstable();
        rdatas.dedup();
        let mut data = rrsig.header.clone();
        for rdata in rdatas {
            let len = u16::try_from(rdata.len()).map_err(|_| "RDATA is too long".to_string())?;
            data.extend_from_slice(signed_owner.wire());
            data.extend_from_slice(&self.rtype.to_be_bytes());
            data.extend_from_slice(&Class::IN.0.to_be_bytes());
            data.extend_from_slice(&rrsig.original_ttl.to_be_bytes());
            data.extend_from_slice(&len.to_be_bytes());
            data.extend_from_slice(rdata);
        }
        Ok(data)
    }
}

fn verify_signature(key: &Key, message: &[u8], sig: &[u8]) -> bool {
    // Zones still sign with 1024-bit RSA keys, which RFC 5702 allows.
    let rsa_sha256 = &signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY;
    let rsa_sha512 = &signature::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY;
    let public = key.public_key();
    // The point is stored without its format byte (RFC 6605 §4).
    let ecdsa = |algorithm: &'static signature::EcdsaVerificationAlgorithm| {
        let point = [&[0x04], public].concat();
        signature::UnparsedPublicKey::new(algorithm, point)
            .verify(message, sig)
            .is_ok()
    };
    let rsa = |algorithm: &'static signature::RsaParameters| {
        rsa_components(public).is_some_and(|(n, e)| {
            signature::RsaPublicKeyComponents { n, e }
                .verify(algorithm, message, sig)
                .is_ok()
        })
    };
    match key.algorithm {
        8 => rsa(rsa_sha256),
        10 => rsa(rsa_sha512),
        13 => ecdsa(&signature::ECDSA_P256_SHA256_FIXED),
        14 => ecdsa(&signature::ECDSA_P384_SHA384_FIXED),
        15 => signature::UnparsedPublicKey::new(&signature::ED25519, public)
            .verify(message, sig)
            .is_ok(),
        _ => false,
    }
}

/// Splits an RSA public key into modulus and exponent (RFC 3110 §2).
fn rsa_components(public: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&first, rest) = public.split_first()?;
    let (exponent_len, rest) = if first == 0 {
        let (len, rest) = rest.split_first_chunk()?;
        (usize::from(u16::from_be_bytes(*len)), rest)
    } else {
        (usize::from(first), rest)
    };
    let (exponent, modulus) = rest.split_at_checked(exponent_len)?;
    Some((modulus, exponent))
}

/// Returns the current UNIX timestamp in seconds, modulo 2^32 like the times
/// in signatures.
pub(crate) fn current_unix_secs() -> u32 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    u32::try_from(secs & u64::from(u32::MAX)).unwrap_or(0)
}
