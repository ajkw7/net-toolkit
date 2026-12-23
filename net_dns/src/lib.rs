//! Parsing of DNS messages (RFC 1035 §4), including the two mDNS bits
//! RFC 6762 takes from the class field.
//!
//! Real traffic is full of record types a given parser doesn't know
//! (HTTPS, NSEC, whatever comes next). RFC 3597 §3 asks for those to be
//! treated as opaque data, so only a message whose *structure* can't be
//! followed is an error here. A record that can be skipped over, but not
//! understood, comes back as [`RData::Unknown`].

#![warn(missing_docs)]

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Longest encoded name, including length bytes and the root (RFC 1035 §3.1).
const MAX_NAME_LEN: usize = 255;

/// Why a message could not be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The message ends in the middle of a field.
    UnexpectedEof,
    /// A compression pointer doesn't point to an earlier position.
    BadPointer,
    /// A label starts with the reserved bits `01` or `10`.
    BadLabel,
    /// A name is longer than 255 bytes.
    NameTooLong,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnexpectedEof => "unexpected end of message",
            Self::BadPointer => "compression pointer does not point backwards",
            Self::BadLabel => "unknown label format",
            Self::NameTooLong => "name is longer than 255 bytes",
        })
    }
}

impl std::error::Error for Error {}

/// A record or question type; any value is valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Type(pub u16);

#[allow(missing_docs)] // named as in the RFCs
impl Type {
    pub const A: Self = Self(1);
    pub const NS: Self = Self(2);
    pub const CNAME: Self = Self(5);
    pub const SOA: Self = Self(6);
    pub const PTR: Self = Self(12);
    pub const DNAME: Self = Self(39);
    pub const MX: Self = Self(15);
    pub const TXT: Self = Self(16);
    pub const AAAA: Self = Self(28);
    pub const SRV: Self = Self(33);
    pub const OPT: Self = Self(41);
    pub const DS: Self = Self(43);
    pub const RRSIG: Self = Self(46);
    pub const NSEC: Self = Self(47);
    pub const DNSKEY: Self = Self(48);
    pub const NSEC3: Self = Self(50);
    pub const SVCB: Self = Self(64);
    pub const HTTPS: Self = Self(65);
    pub const CAA: Self = Self(257);
    /// `*`, valid only in a question.
    pub const ANY: Self = Self(255);
}

/// A record or question class; any value is valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Class(pub u16);

impl Class {
    /// The Internet.
    pub const IN: Self = Self(1);
}

/// The outcome a server reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResponseCode(pub u8);

impl ResponseCode {
    /// Success.
    pub const NO_ERROR: Self = Self(0);
    /// Format error.
    pub const FORMERR: Self = Self(1);
    /// Server failure.
    pub const SERVFAIL: Self = Self(2);
    /// Name error (non-existent domain).
    pub const NXDOMAIN: Self = Self(3);
    /// Not implemented.
    pub const NOTIMP: Self = Self(4);
    /// Refused.
    pub const REFUSED: Self = Self(5);
}

impl fmt::Display for ResponseCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            0 => f.write_str("NOERROR"),
            1 => f.write_str("FORMERR"),
            2 => f.write_str("SERVFAIL"),
            3 => f.write_str("NXDOMAIN"),
            4 => f.write_str("NOTIMP"),
            5 => f.write_str("REFUSED"),
            code => write!(f, "RCODE {code}"),
        }
    }
}

/// The fixed message header, without the section counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Transaction ID.
    pub id: u16,
    /// `true` for a query, `false` for a response (the QR bit inverted).
    pub query: bool,
    /// Query kind (bits 11..=14 of flags).
    pub opcode: u8,
    /// AA: the responder is an authority for the name.
    pub authoritative: bool,
    /// TC: the message was cut to fit the transport.
    pub truncated: bool,
    /// RD: recursion desired.
    pub recursion_desired: bool,
    /// RA: recursion available.
    pub recursion_available: bool,
    /// AD: authentic data (DNSSEC verified by the server).
    pub authentic_data: bool,
    /// CD: checking disabled (skip server DNSSEC validation).
    pub checking_disabled: bool,
    /// RCODE.
    pub response_code: ResponseCode,
}

/// A decoded domain name. [`fmt::Display`] joins the labels with dots and
/// leaves out the root, so `example.com.` prints as `example.com`. Bytes
/// that aren't UTF-8 are replaced by U+FFFD.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Name {
    text: String,
    /// Uncompressed encoding. Unlike `text`, it keeps label boundaries (a
    /// label may contain a dot) and bytes that aren't UTF-8.
    wire: Vec<u8>,
    wire_len: usize,
}

impl Name {
    /// Decodes the name at `offset`, following compression pointers into
    /// the rest of `message`.
    ///
    /// # Errors
    /// Returns an [`Error`] if the name is cut off, malformed or too long.
    pub fn parse(message: &[u8], offset: usize) -> Result<Self, Error> {
        let mut text = Vec::new();
        let mut wire = Vec::new();
        let mut decoded_len = 1; // the root
        let mut wire_len = None;
        let mut segment = offset;
        let mut pos = offset;
        loop {
            let len = *message.get(pos).ok_or(Error::UnexpectedEof)?;
            match len & 0xC0 {
                0x00 => {
                    pos += 1;
                    if len == 0 {
                        break;
                    }
                    let end = pos + usize::from(len);
                    let label = message.get(pos..end).ok_or(Error::UnexpectedEof)?;
                    decoded_len += label.len() + 1;
                    if decoded_len > MAX_NAME_LEN {
                        return Err(Error::NameTooLong);
                    }
                    if !text.is_empty() {
                        text.push(b'.');
                    }
                    text.extend_from_slice(label);
                    wire.push(len);
                    wire.extend_from_slice(label);
                    pos = end;
                }
                0xC0 => {
                    let target = usize::from(read_u16(message, pos)? & 0x3FFF);
                    // Every jump goes further back, so this ends.
                    if target >= segment {
                        return Err(Error::BadPointer);
                    }
                    wire_len.get_or_insert_with(|| pos + 2 - offset);
                    segment = target;
                    pos = target;
                }
                _ => return Err(Error::BadLabel),
            }
        }
        wire.push(0);
        Ok(Self {
            text: String::from_utf8_lossy(&text).into_owned(),
            wire,
            wire_len: wire_len.unwrap_or_else(|| pos - offset),
        })
    }

    /// The name uncompressed and in lowercase (RFC 4034 §6.2), taken from
    /// the labels as received rather than from the printed form.
    pub fn canonical_wire(&self) -> Vec<u8> {
        // Length bytes are at most 63, below any ASCII letter.
        self.wire.to_ascii_lowercase()
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// Encodes a domain name in canonical uncompressed lowercase wire format
/// (RFC 4034 §6.2), suitable for DNSSEC signature computation.
///
/// # Errors
/// Returns [`Error::BadLabel`] for empty internal labels or labels over 63
/// bytes, or [`Error::NameTooLong`] if the encoded name exceeds 255 bytes.
pub fn encode_canonical_name(name: &str) -> Result<Vec<u8>, Error> {
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    if trimmed.is_empty() {
        return Ok(vec![0]);
    }
    let mut out = Vec::with_capacity(trimmed.len() + 2);
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(Error::BadLabel);
        }
        let len = u8::try_from(label.len()).map_err(|_| Error::BadLabel)?;
        out.push(len);
        for b in label.bytes() {
            out.push(b.to_ascii_lowercase());
        }
        if out.len() >= MAX_NAME_LEN {
            return Err(Error::NameTooLong);
        }
    }
    out.push(0);
    if out.len() > MAX_NAME_LEN {
        return Err(Error::NameTooLong);
    }
    Ok(out)
}

/// The strings of a TXT record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Txt<'a>(&'a [u8]);

impl<'a> Txt<'a> {
    fn parse(rdata: &'a [u8]) -> Option<Self> {
        let mut rest = rdata;
        while let Some((&len, tail)) = rest.split_first() {
            rest = tail.get(usize::from(len)..)?;
        }
        Some(Self(rdata))
    }

    /// The strings in order, without their length bytes.
    pub fn iter(&self) -> impl Iterator<Item = &'a [u8]> + use<'a> {
        let mut rest = self.0;
        std::iter::from_fn(move || {
            let (&len, tail) = rest.split_first()?;
            let (item, next) = tail.split_at_checked(usize::from(len))?;
            rest = next;
            Some(item)
        })
    }
}

/// The data of an SRV record (RFC 2782).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Srv {
    /// Lower is preferred.
    pub priority: u16,
    /// Relative share among targets of equal priority.
    pub weight: u16,
    /// Service port.
    pub port: u16,
    /// Host that provides the service.
    pub target: Name,
}

/// The data of an RRSIG record (RFC 4034 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rrsig<'a> {
    /// RRset type covered by this signature.
    pub type_covered: Type,
    /// DNSSEC algorithm number.
    pub algorithm: u8,
    /// Number of labels in the original owner name.
    pub labels: u8,
    /// Original TTL of the covered RRset.
    pub orig_ttl: u32,
    /// Signature expiration (UNIX seconds, serial arithmetic).
    pub sig_expiration: u32,
    /// Signature inception (UNIX seconds, serial arithmetic).
    pub sig_inception: u32,
    /// Key tag of the signing DNSKEY.
    pub key_tag: u16,
    /// Signer zone name.
    pub signer_name: Name,
    /// Raw cryptographic signature bytes.
    pub signature: &'a [u8],
}

/// A single key/value parameter inside an SVCB or HTTPS record (RFC 9460 §2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SvcParam<'a> {
    /// SvcParamKey identifier (e.g. 1=alpn, 3=port, 4=ipv4hint, 5=ech, 6=ipv6hint).
    pub key: u16,
    /// Raw parameter value bytes.
    pub value: &'a [u8],
}

impl<'a> SvcParam<'a> {
    /// ALPN SvcParamKey (RFC 9460 §7.1).
    pub const KEY_ALPN: u16 = 1;
    /// Port SvcParamKey (RFC 9460 §7.2).
    pub const KEY_PORT: u16 = 3;
    /// IPv4 hint SvcParamKey (RFC 9460 §7.3).
    pub const KEY_IPV4HINT: u16 = 4;
    /// Encrypted Client Hello SvcParamKey (RFC 9460 / RFC 9849).
    pub const KEY_ECH: u16 = 5;
    /// IPv6 hint SvcParamKey (RFC 9460 §7.3).
    pub const KEY_IPV6HINT: u16 = 6;

    /// Parses ALPN protocol IDs if `key == KEY_ALPN`.
    pub fn alpn(&self) -> Vec<&'a str> {
        if self.key != Self::KEY_ALPN {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut rest = self.value;
        while let Some((&len, tail)) = rest.split_first() {
            let Some((item, next)) = tail.split_at_checked(usize::from(len)) else {
                break;
            };
            if let Ok(s) = std::str::from_utf8(item) {
                out.push(s);
            }
            rest = next;
        }
        out
    }

    /// Parses the 16-bit port if `key == KEY_PORT` and value is 2 bytes.
    pub fn port(&self) -> Option<u16> {
        if self.key != Self::KEY_PORT {
            return None;
        }
        let pair: [u8; 2] = self.value.try_into().ok()?;
        Some(u16::from_be_bytes(pair))
    }

    /// Parses IPv4 address hints if `key == KEY_IPV4HINT`.
    pub fn ipv4_hints(&self) -> Vec<Ipv4Addr> {
        if self.key != Self::KEY_IPV4HINT || !self.value.len().is_multiple_of(4) {
            return Vec::new();
        }
        self.value
            .as_chunks::<4>()
            .0
            .iter()
            .copied()
            .map(Ipv4Addr::from)
            .collect()
    }

    /// Parses IPv6 address hints if `key == KEY_IPV6HINT`.
    pub fn ipv6_hints(&self) -> Vec<Ipv6Addr> {
        if self.key != Self::KEY_IPV6HINT || !self.value.len().is_multiple_of(16) {
            return Vec::new();
        }
        self.value
            .as_chunks::<16>()
            .0
            .iter()
            .copied()
            .map(Ipv6Addr::from)
            .collect()
    }

    /// Returns the raw ECHConfigList bytes if `key == KEY_ECH`.
    pub fn ech(&self) -> Option<&'a [u8]> {
        (self.key == Self::KEY_ECH && !self.value.is_empty()).then_some(self.value)
    }
}

/// The data of an SVCB (64) or HTTPS (65) record (RFC 9460).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Svcb<'a> {
    /// Priority (0 = AliasMode, >0 = ServiceMode).
    pub priority: u16,
    /// Target domain name (empty string represents `.`).
    pub target: Name,
    /// Service parameters in wire order.
    pub params: Vec<SvcParam<'a>>,
}

/// Decoded EDNS0 OPT pseudo-record metadata (RFC 6891).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Edns<'a> {
    /// Requestor's maximum UDP payload size.
    pub udp_payload_size: u16,
    /// Upper 8 bits of the extended 12-bit RCODE.
    pub extended_rcode: u8,
    /// EDNS version (0 for RFC 6891).
    pub version: u8,
    /// DNSSEC OK (DO) bit.
    pub dnssec_ok: bool,
    /// Raw EDNS option bytes.
    pub data: &'a [u8],
}

/// Decodes RFC 4034 §4.1.2 / RFC 5155 NSEC/NSEC3 type bit maps into a list of [`Type`] values.
///
/// # Errors
/// Returns [`Error::UnexpectedEof`] if a window block is truncated or malformed.
pub fn parse_nsec_type_bit_maps(bytes: &[u8]) -> Result<Vec<Type>, Error> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let window = *bytes.get(pos).ok_or(Error::UnexpectedEof)?;
        let len = usize::from(*bytes.get(pos + 1).ok_or(Error::UnexpectedEof)?);
        if len == 0 || len > 32 {
            return Err(Error::UnexpectedEof);
        }
        let start = pos + 2;
        let end = start + len;
        let bitmap = bytes.get(start..end).ok_or(Error::UnexpectedEof)?;
        let base = u16::from(window) << 8;
        for (byte_idx, &octet) in bitmap.iter().enumerate() {
            for bit in 0u16..8 {
                if octet & (0x80u8 >> bit) != 0 {
                    let offset = u16::try_from(byte_idx).unwrap_or(0) * 8 + bit;
                    out.push(Type(base | offset));
                }
            }
        }
        pos = end;
    }
    Ok(out)
}

/// The data of a record of class IN.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[allow(missing_docs)] // named as in the RFCs
pub enum RData<'a> {
    A(Ipv4Addr),
    AAAA(Ipv6Addr),
    Ns(Name),
    CNAME(Name),
    Soa {
        mname: Name,
        rname: Name,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minimum: u32,
    },
    PTR(Name),
    Mx {
        preference: u16,
        exchange: Name,
    },
    SRV(Srv),
    TXT(Txt<'a>),
    Ds {
        key_tag: u16,
        algorithm: u8,
        digest_type: u8,
        digest: &'a [u8],
    },
    Dnskey {
        flags: u16,
        protocol: u8,
        algorithm: u8,
        public_key: &'a [u8],
    },
    Rrsig(Rrsig<'a>),
    Nsec {
        next_domain_name: Name,
        type_bit_maps: &'a [u8],
    },
    Nsec3 {
        hash_alg: u8,
        flags: u8,
        iterations: u16,
        salt: &'a [u8],
        next_hashed_owner: &'a [u8],
        type_bit_maps: &'a [u8],
    },
    Svcb(Svcb<'a>),
    /// Any other type or class, or data that isn't valid for its type.
    Unknown,
}

impl<'a> RData<'a> {
    /// Decodes the `len` bytes at `offset` as data of type `rtype`. Names
    /// inside it may point into the rest of `message`.
    ///
    /// # Errors
    /// Returns [`Error::UnexpectedEof`] if `message` is too short.
    pub fn parse(rtype: Type, message: &'a [u8], offset: usize, len: usize) -> Result<Self, Error> {
        let rdata = message
            .get(offset..offset + len)
            .ok_or(Error::UnexpectedEof)?;
        Ok(Self::decode(rtype, message, offset, rdata).unwrap_or(Self::Unknown))
    }

    fn decode(rtype: Type, message: &'a [u8], offset: usize, rdata: &'a [u8]) -> Option<Self> {
        // A name `skip` bytes into the data, which must not run past it.
        let name_at = |skip: usize| {
            Name::parse(message, offset + skip)
                .ok()
                .filter(|name| skip + name.wire_len <= rdata.len())
        };
        Some(match rtype {
            Type::A => Self::A(<[u8; 4]>::try_from(rdata).ok()?.into()),
            Type::AAAA => Self::AAAA(<[u8; 16]>::try_from(rdata).ok()?.into()),
            Type::NS => Self::Ns(name_at(0)?),
            Type::CNAME => Self::CNAME(name_at(0)?),
            Type::PTR => Self::PTR(name_at(0)?),
            Type::MX => Self::Mx {
                preference: read_u16(rdata, 0).ok()?,
                exchange: name_at(2)?,
            },
            Type::SOA => Self::decode_soa(message, offset, rdata)?,
            Type::SRV => Self::SRV(Srv {
                priority: read_u16(rdata, 0).ok()?,
                weight: read_u16(rdata, 2).ok()?,
                port: read_u16(rdata, 4).ok()?,
                target: name_at(6)?,
            }),
            Type::TXT => Self::TXT(Txt::parse(rdata)?),
            Type::DS => Self::decode_ds(rdata)?,
            Type::DNSKEY => Self::decode_dnskey(rdata)?,
            Type::RRSIG => Self::decode_rrsig(message, offset, rdata)?,
            Type::NSEC => {
                let next_domain_name = name_at(0)?;
                let type_bit_maps = rdata.get(next_domain_name.wire_len..)?;
                Self::Nsec {
                    next_domain_name,
                    type_bit_maps,
                }
            }
            Type::NSEC3 => Self::decode_nsec3(rdata)?,
            Type::SVCB | Type::HTTPS => Self::decode_svcb(message, offset, rdata)?,
            _ => return None,
        })
    }

    fn decode_soa(message: &'a [u8], offset: usize, rdata: &'a [u8]) -> Option<Self> {
        let mname = Name::parse(message, offset)
            .ok()
            .filter(|n| n.wire_len <= rdata.len())?;
        let rname_off = mname.wire_len;
        let rname = Name::parse(message, offset + rname_off)
            .ok()
            .filter(|n| rname_off + n.wire_len <= rdata.len())?;
        let num_off = rname_off + rname.wire_len;
        Some(Self::Soa {
            mname,
            rname,
            serial: read_u32(rdata, num_off).ok()?,
            refresh: read_u32(rdata, num_off + 4).ok()?,
            retry: read_u32(rdata, num_off + 8).ok()?,
            expire: read_u32(rdata, num_off + 12).ok()?,
            minimum: read_u32(rdata, num_off + 16).ok()?,
        })
    }

    fn decode_ds(rdata: &'a [u8]) -> Option<Self> {
        let digest = rdata.get(4..)?;
        if digest.is_empty() {
            return None;
        }
        Some(Self::Ds {
            key_tag: read_u16(rdata, 0).ok()?,
            algorithm: *rdata.get(2)?,
            digest_type: *rdata.get(3)?,
            digest,
        })
    }

    fn decode_dnskey(rdata: &'a [u8]) -> Option<Self> {
        let public_key = rdata.get(4..)?;
        Some(Self::Dnskey {
            flags: read_u16(rdata, 0).ok()?,
            protocol: *rdata.get(2)?,
            algorithm: *rdata.get(3)?,
            public_key,
        })
    }

    fn decode_rrsig(message: &'a [u8], offset: usize, rdata: &'a [u8]) -> Option<Self> {
        let signer_name = Name::parse(message, offset + 18)
            .ok()
            .filter(|n| 18 + n.wire_len <= rdata.len())?;
        let sig_off = 18 + signer_name.wire_len;
        let signature = rdata.get(sig_off..)?;
        Some(Self::Rrsig(Rrsig {
            type_covered: Type(read_u16(rdata, 0).ok()?),
            algorithm: *rdata.get(2)?,
            labels: *rdata.get(3)?,
            orig_ttl: read_u32(rdata, 4).ok()?,
            sig_expiration: read_u32(rdata, 8).ok()?,
            sig_inception: read_u32(rdata, 12).ok()?,
            key_tag: read_u16(rdata, 16).ok()?,
            signer_name,
            signature,
        }))
    }

    fn decode_nsec3(rdata: &'a [u8]) -> Option<Self> {
        let hash_alg = *rdata.first()?;
        let flags = *rdata.get(1)?;
        let iterations = read_u16(rdata, 2).ok()?;
        let salt_len = usize::from(*rdata.get(4)?);
        let salt_end = 5 + salt_len;
        let salt = rdata.get(5..salt_end)?;
        let hash_len = usize::from(*rdata.get(salt_end)?);
        let hash_start = salt_end + 1;
        let hash_end = hash_start + hash_len;
        let next_hashed_owner = rdata.get(hash_start..hash_end)?;
        let type_bit_maps = rdata.get(hash_end..)?;
        Some(Self::Nsec3 {
            hash_alg,
            flags,
            iterations,
            salt,
            next_hashed_owner,
            type_bit_maps,
        })
    }

    fn decode_svcb(message: &'a [u8], offset: usize, rdata: &'a [u8]) -> Option<Self> {
        let priority = read_u16(rdata, 0).ok()?;
        let target = Name::parse(message, offset + 2)
            .ok()
            .filter(|n| 2 + n.wire_len <= rdata.len())?;
        let mut pos = 2 + target.wire_len;
        let mut params = Vec::new();
        while pos < rdata.len() {
            let key = read_u16(rdata, pos).ok()?;
            let val_len = usize::from(read_u16(rdata, pos + 2).ok()?);
            let val_start = pos + 4;
            let val_end = val_start + val_len;
            let value = rdata.get(val_start..val_end)?;
            params.push(SvcParam { key, value });
            pos = val_end;
        }
        Some(Self::Svcb(Svcb {
            priority,
            target,
            params,
        }))
    }
}

/// One entry of the question section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// Name asked about.
    pub qname: Name,
    /// mDNS QU bit (RFC 6762 §5.4): a unicast response is preferred.
    pub prefer_unicast: bool,
    /// Type asked for.
    pub qtype: Type,
    /// Class asked for, without the QU bit.
    pub qclass: Class,
}

/// One entry of the answer, authority or additional section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceRecord<'a> {
    /// Name the record belongs to.
    pub name: Name,
    /// mDNS cache-flush bit (RFC 6762 §10.2).
    pub multicast_unique: bool,
    /// Record type, also set when `data` is [`RData::Unknown`].
    pub rtype: Type,
    /// Record class, without the cache-flush bit.
    pub cls: Class,
    /// Seconds the record may be cached; 0 if the top bit was set (RFC 2181 §8).
    pub ttl: u32,
    /// Decoded data.
    pub data: RData<'a>,
    /// Raw wire RDATA bytes as received in the message.
    pub raw_rdata: &'a [u8],
    /// Where `raw_rdata` starts in the message.
    pub rdata_offset: usize,
}

/// Where the domain names are in the data of the types RFC 4034 §6.2 (as
/// corrected by RFC 6840 §5.1) puts in lowercase: how many bytes come
/// before the first name, and how many names follow each other there.
fn canonical_names(rtype: Type, rdata: &[u8]) -> Option<(usize, usize)> {
    Some(match rtype.0 {
        // NS, MD, MF, CNAME, MB, MG, MR, PTR, DNAME
        2..=5 | 7..=9 | 12 | 39 => (0, 1),
        // SOA, MINFO, RP
        6 | 14 | 17 => (0, 2),
        // MX, AFSDB, RT, KX
        15 | 18 | 21 | 36 => (2, 1),
        26 => (2, 2),       // PX
        33 => (6, 1),       // SRV
        24 | 46 => (18, 1), // SIG, RRSIG
        35 => {
            // NAPTR: order, preference, three strings, then the name.
            let mut pos = 4;
            for _ in 0..3 {
                pos += 1 + usize::from(*rdata.get(pos)?);
            }
            (pos, 1)
        }
        _ => return None,
    })
}

impl ResourceRecord<'_> {
    /// The data in the canonical form DNSSEC signs (RFC 4034 §6.2): names
    /// decompressed and in lowercase, for the types that call for it.
    /// `message` must be the message this record was parsed from.
    ///
    /// # Errors
    /// Returns an [`Error`] if a name in the data is malformed or runs past
    /// its end.
    pub fn canonical_rdata(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let Some((prefix, names)) = canonical_names(self.rtype, self.raw_rdata) else {
            return Ok(self.raw_rdata.to_vec());
        };
        let mut out = self
            .raw_rdata
            .get(..prefix)
            .ok_or(Error::UnexpectedEof)?
            .to_vec();
        let mut pos = prefix;
        for _ in 0..names {
            let name = Name::parse(message, self.rdata_offset + pos)?;
            pos += name.wire_len;
            out.extend_from_slice(&name.canonical_wire());
        }
        out.extend_from_slice(self.raw_rdata.get(pos..).ok_or(Error::UnexpectedEof)?);
        Ok(out)
    }
}

/// A parsed message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet<'a> {
    /// Fixed header.
    pub header: Header,
    /// Question section.
    pub questions: Vec<Question>,
    /// Answer section.
    pub answers: Vec<ResourceRecord<'a>>,
    /// Authority section.
    pub nameservers: Vec<ResourceRecord<'a>>,
    /// Additional section, without EDNS OPT pseudo-records (RFC 6891).
    pub additional: Vec<ResourceRecord<'a>>,
    /// Parsed EDNS0 OPT pseudo-record, if present.
    pub edns: Option<Edns<'a>>,
}

impl<'a> Packet<'a> {
    /// Parses `message`. Bytes after the last record are ignored.
    ///
    /// # Errors
    /// Returns an [`Error`] if the sections can't be followed to their end.
    pub fn parse(message: &'a [u8]) -> Result<Self, Error> {
        let flags = read_u16(message, 2)?;
        let header = Header {
            id: read_u16(message, 0)?,
            query: flags & 0x8000 == 0,
            opcode: ((flags >> 11) & 0x000F) as u8,
            authoritative: flags & 0x0400 != 0,
            truncated: flags & 0x0200 != 0,
            recursion_desired: flags & 0x0100 != 0,
            recursion_available: flags & 0x0080 != 0,
            authentic_data: flags & 0x0020 != 0,
            checking_disabled: flags & 0x0010 != 0,
            response_code: ResponseCode((flags & 0x000F) as u8),
        };
        let mut pos = 12;

        // The counts are not trusted for allocation.
        let mut questions = Vec::new();
        for _ in 0..read_u16(message, 4)? {
            questions.push(parse_question(message, &mut pos)?);
        }
        let mut section = |count: u16| {
            (0..count)
                .map(|_| parse_record(message, &mut pos))
                .collect::<Result<Vec<_>, _>>()
        };
        let answers = section(read_u16(message, 6)?)?;
        let nameservers = section(read_u16(message, 8)?)?;
        let raw_additional = section(read_u16(message, 10)?)?;
        let mut edns = None;
        let mut additional = Vec::with_capacity(raw_additional.len());
        for record in raw_additional {
            if record.rtype == Type::OPT {
                if edns.is_none() {
                    edns = Some(parse_edns(&record));
                }
            } else {
                additional.push(record);
            }
        }

        Ok(Self {
            header,
            questions,
            answers,
            nameservers,
            additional,
            edns,
        })
    }
}

fn parse_edns<'a>(record: &ResourceRecord<'a>) -> Edns<'a> {
    let raw_class = record.cls.0 | if record.multicast_unique { 0x8000 } else { 0 };
    Edns {
        udp_payload_size: raw_class,
        extended_rcode: (record.ttl >> 24) as u8,
        version: ((record.ttl >> 16) & 0xFF) as u8,
        dnssec_ok: record.ttl & 0x8000 != 0,
        data: record.raw_rdata,
    }
}

fn parse_question(message: &[u8], pos: &mut usize) -> Result<Question, Error> {
    let qname = Name::parse(message, *pos)?;
    let fixed = *pos + qname.wire_len;
    let class = read_u16(message, fixed + 2)?;
    let question = Question {
        qname,
        prefer_unicast: class & 0x8000 != 0,
        qtype: Type(read_u16(message, fixed)?),
        qclass: Class(class & 0x7FFF),
    };
    *pos = fixed + 4;
    Ok(question)
}

fn parse_record<'a>(message: &'a [u8], pos: &mut usize) -> Result<ResourceRecord<'a>, Error> {
    let name = Name::parse(message, *pos)?;
    let fixed = *pos + name.wire_len;
    let rtype = Type(read_u16(message, fixed)?);
    let class = read_u16(message, fixed + 2)?;
    let cls = Class(class & 0x7FFF);
    let raw_ttl =
        u32::from(read_u16(message, fixed + 4)?) << 16 | u32::from(read_u16(message, fixed + 6)?);
    let len = usize::from(read_u16(message, fixed + 8)?);
    let start = fixed + 10;
    let raw_rdata = message
        .get(start..start + len)
        .ok_or(Error::UnexpectedEof)?;
    let mut data = RData::parse(rtype, message, start, len)?;
    if cls != Class::IN {
        data = RData::Unknown;
    }
    *pos = start + len;
    let ttl = if rtype == Type::OPT {
        raw_ttl
    } else if raw_ttl > 0x7FFF_FFFF {
        0
    } else {
        raw_ttl
    };
    Ok(ResourceRecord {
        name,
        multicast_unique: class & 0x8000 != 0,
        rtype,
        cls,
        ttl,
        data,
        raw_rdata,
        rdata_offset: start,
    })
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, Error> {
    bytes
        .get(offset..offset + 2)
        .and_then(|pair| pair.try_into().ok())
        .map(u16::from_be_bytes)
        .ok_or(Error::UnexpectedEof)
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, Error> {
    bytes
        .get(offset..offset + 4)
        .and_then(|quad| quad.try_into().ok())
        .map(u32::from_be_bytes)
        .ok_or(Error::UnexpectedEof)
}

#[cfg(test)]
mod tests {
    use super::*;

    const QUESTION: &[u8] = b"\x07example\x03com\x00\x00\x01\x00\x01";

    /// A response to an A query for example.com carrying `records` as `count` answers.
    fn response(count: u8, records: &[u8]) -> Vec<u8> {
        let mut message = vec![0x06, 0x25, 0x81, 0x80, 0, 1, 0, count, 0, 0, 0, 0];
        message.extend_from_slice(QUESTION);
        message.extend_from_slice(records);
        message
    }

    fn record(rtype: u16, class: u16, rdata: &[u8]) -> Vec<u8> {
        let mut out = vec![0xC0, 0x0C];
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&class.to_be_bytes());
        out.extend_from_slice(&300u32.to_be_bytes());
        out.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
        out.extend_from_slice(rdata);
        out
    }

    #[test]
    fn parses_header_question_and_answer() {
        let message = response(1, &record(1, 0x8001, &[93, 184, 216, 34]));
        let packet = Packet::parse(&message).unwrap();
        assert_eq!(packet.header.id, 1573);
        assert!(!packet.header.query && !packet.header.truncated && !packet.header.authoritative);
        assert_eq!(packet.header.response_code, ResponseCode::NO_ERROR);
        let question = packet.questions.first().unwrap();
        assert_eq!(question.qname.to_string(), "example.com");
        assert_eq!((question.qtype, question.qclass), (Type::A, Class::IN));
        let answer = packet.answers.first().unwrap();
        assert_eq!(answer.name.to_string(), "example.com");
        assert_eq!((answer.ttl, answer.multicast_unique), (300, true));
        assert_eq!(answer.data, RData::A(Ipv4Addr::new(93, 184, 216, 34)));
    }

    #[test]
    fn unknown_types_classes_and_bad_rdata_do_not_hide_other_records() {
        let mut records = record(65, 1, &[0, 1, 0, 0, 1, 0, 3, 2, b'h', b'2']); // valid HTTPS
        records.extend(record(0xFF01, 1, &[])); // private use
        records.extend(record(1, 0x7ABC, &[1, 2, 3, 4])); // unknown class
        records.extend(record(1, 1, &[1, 2, 3])); // A with 3 bytes
        records.extend(record(16, 1, &[9, b'x'])); // TXT string past its end
        records.extend(record(12, 1, &[3, b'a'])); // PTR name past its end
        records.extend(record(1, 1, &[10, 0, 0, 1]));
        let message = response(7, &records);
        let packet = Packet::parse(&message).unwrap();
        let (last, rest) = packet.answers.split_last().unwrap();
        assert_eq!(rest.len(), 6);
        assert!(matches!(rest.first().unwrap().data, RData::Svcb(_)));
        assert_eq!(rest.first().unwrap().rtype, Type::HTTPS);
        assert!(
            rest.get(1..)
                .unwrap()
                .iter()
                .all(|r| r.data == RData::Unknown)
        );
        assert_eq!(last.data, RData::A(Ipv4Addr::new(10, 0, 0, 1)));
    }

    #[test]
    fn a_question_of_an_unknown_type_is_kept() {
        let mut query = vec![0, 1, 1, 0x40, 0, 1, 0, 0, 0, 0, 0, 0]; // reserved Z bit set
        query.extend_from_slice(b"\x07example\x03com\x00\x00\x41\x80\x01");
        let packet = Packet::parse(&query).unwrap();
        let question = packet.questions.first().unwrap();
        assert_eq!(question.qtype, Type(65));
        assert!(question.prefer_unicast);
        assert_eq!(question.qclass, Class::IN);
    }

    #[test]
    fn edns_opt_is_left_out_of_additional() {
        let mut message = response(0, b"\x00\x00\x29\x10\x00\x00\x00\x00\x00\x00\x00");
        *message.get_mut(11).unwrap() = 1;
        assert!(Packet::parse(&message).unwrap().additional.is_empty());
    }

    #[test]
    fn every_truncation_is_an_error() {
        let mut records = record(33, 1, b"\x00\x01\x00\x02\x1f\x90\x03srv\xC0\x0C");
        records.extend(record(28, 1, &[1; 16]));
        let message = response(2, &records);
        assert!(Packet::parse(&message).is_ok());
        for len in 0..message.len() {
            let cut = message.get(..len).unwrap();
            assert_eq!(Packet::parse(cut), Err(Error::UnexpectedEof), "{len} bytes");
        }
    }

    #[test]
    fn srv_and_txt_are_decoded() {
        let mut records = record(33, 1, b"\x00\x01\x00\x02\x1f\x90\x03srv\xC0\x0C");
        records.extend(record(16, 1, b"\x03a=1\x00\x01b"));
        let message = response(2, &records);
        let packet = Packet::parse(&message).unwrap();
        let [srv, txt] = packet.answers.as_slice() else {
            unreachable!("two answers")
        };
        let RData::SRV(srv) = &srv.data else {
            unreachable!("an SRV record")
        };
        assert_eq!((srv.priority, srv.weight, srv.port), (1, 2, 8080));
        assert_eq!(srv.target.to_string(), "srv.example.com");
        let RData::TXT(txt) = &txt.data else {
            unreachable!("a TXT record")
        };
        assert_eq!(
            txt.iter().collect::<Vec<_>>(),
            [&b"a=1"[..], &b""[..], &b"b"[..]]
        );
    }

    #[test]
    fn pointers_must_go_backwards() {
        // To itself, forwards, and a loop between two names.
        assert_eq!(Name::parse(&[0xC0, 0], 0), Err(Error::BadPointer));
        assert_eq!(Name::parse(&[0xC0, 2, 0], 0), Err(Error::BadPointer));
        let looped = [1, b'a', 0xC0, 4, 1, b'b', 0xC0, 0];
        assert_eq!(Name::parse(&looped, 4), Err(Error::BadPointer));
        // Into the middle of the same name.
        assert_eq!(
            Name::parse(&[1, b'a', 1, b'b', 0xC0, 2], 0),
            Err(Error::BadPointer)
        );

        let nested = b"\x02xx\x00\x02yy\xc0\x00\x02zz\xc0\x04";
        let name = Name::parse(nested, 9).unwrap();
        assert_eq!(name.to_string(), "zz.yy.xx");
        assert_eq!(name.wire_len, 5);
    }

    #[test]
    fn names_are_limited_to_255_bytes_and_known_label_formats() {
        let mut longest = Vec::new();
        for len in [63u8, 63, 63, 61] {
            longest.push(len);
            longest.extend(std::iter::repeat_n(b'a', usize::from(len)));
        }
        longest.push(0);
        assert_eq!(longest.len(), 255);
        assert_eq!(Name::parse(&longest, 0).unwrap().wire_len, 255);
        // One more label in front, compressed.
        let start = longest.len();
        longest.extend_from_slice(&[1, b'b', 0xC0, 0]);
        assert_eq!(Name::parse(&longest, start), Err(Error::NameTooLong));

        assert_eq!(Name::parse(&[0x41, b'a', 0], 0), Err(Error::BadLabel));
        assert_eq!(Name::parse(&[0], 0).unwrap().to_string(), "");
    }

    #[test]
    fn utf8_labels_are_kept_and_other_bytes_replaced() {
        let name = Name::parse("\x05Büro\x00".as_bytes(), 0).unwrap();
        assert_eq!(name.to_string(), "Büro");
        let name = Name::parse(&[2, 0xFF, b'x', 0], 0).unwrap();
        assert_eq!(name.to_string(), "\u{FFFD}x");
    }

    #[test]
    fn parses_header_flags_and_edns_do_bit() {
        // flags: QR=1, RD=1, RA=1, AD=1, CD=1, RCODE=0 -> 0x81B0
        let mut msg = vec![0x12, 0x34, 0x81, 0xB0, 0, 1, 0, 0, 0, 0, 0, 1];
        msg.extend_from_slice(QUESTION);
        // OPT: root name (0), type 41, udp=1232 (0x04D0), ext_rcode=0x01, ver=0, DO=1 (0x8000), rdlen=0
        msg.extend_from_slice(&[
            0x00, 0x00, 0x29, 0x04, 0xD0, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00,
        ]);
        let packet = Packet::parse(&msg).unwrap();
        assert!(packet.header.recursion_desired);
        assert!(packet.header.recursion_available);
        assert!(packet.header.authentic_data);
        assert!(packet.header.checking_disabled);
        assert!(packet.additional.is_empty());
        let edns = packet.edns.unwrap();
        assert_eq!(edns.udp_payload_size, 1232);
        assert_eq!(edns.extended_rcode, 1);
        assert_eq!(edns.version, 0);
        assert!(edns.dnssec_ok);
    }

    #[test]
    fn parses_ns_mx_and_soa_records() {
        let mut records = record(Type::NS.0, 1, b"\x02ns\x07example\x03com\x00");
        records.extend(record(Type::MX.0, 1, b"\x00\x0A\x04mail\xC0\x0C"));
        let mut soa_rdata = b"\x03ns1\xC0\x0C\x05admin\xC0\x0C".to_vec();
        for n in [100u32, 3600, 600, 86400, 300] {
            soa_rdata.extend_from_slice(&n.to_be_bytes());
        }
        records.extend(record(Type::SOA.0, 1, &soa_rdata));
        let raw = response(3, &records);
        let packet = Packet::parse(&raw).unwrap();
        assert!(matches!(
            &packet.answers.first().unwrap().data,
            RData::Ns(n) if n.to_string() == "ns.example.com"
        ));
        assert!(matches!(
            &packet.answers.get(1).unwrap().data,
            RData::Mx { preference: 10, exchange } if exchange.to_string() == "mail.example.com"
        ));
        assert!(matches!(
            &packet.answers.get(2).unwrap().data,
            RData::Soa {
                serial: 100,
                refresh: 3600,
                retry: 600,
                expire: 86400,
                minimum: 300,
                ..
            }
        ));
    }

    #[test]
    fn parses_dnssec_ds_dnskey_rrsig_nsec_and_nsec3() {
        let mut ds = vec![0x4F, 0x66, 8, 2]; // key_tag=20326, alg=8, digest=2
        ds.extend_from_slice(&[0xAA; 32]);
        let mut dnskey = vec![0x01, 0x01, 3, 15]; // KSK, proto=3, ed25519
        dnskey.extend_from_slice(&[0xBB; 32]);
        let mut rrsig = vec![0, 1, 15, 2]; // type A, alg 15, labels 2
        rrsig.extend_from_slice(&300u32.to_be_bytes()); // orig_ttl
        rrsig.extend_from_slice(&2000u32.to_be_bytes()); // exp
        rrsig.extend_from_slice(&1000u32.to_be_bytes()); // inc
        rrsig.extend_from_slice(&0x1234u16.to_be_bytes()); // key_tag
        rrsig.extend_from_slice(b"\x07example\x03com\x00");
        rrsig.extend_from_slice(&[0xCC; 64]);
        let nsec = b"\x04next\xC0\x0C\x00\x01\x40"; // A bit (0x40 in window 0 byte 0)
        let nsec3 = b"\x01\x00\x00\x05\x02\xAB\xCD\x04\x01\x02\x03\x04\x00\x01\x40";

        let mut records = record(Type::DS.0, 1, &ds);
        records.extend(record(Type::DNSKEY.0, 1, &dnskey));
        records.extend(record(Type::RRSIG.0, 1, &rrsig));
        records.extend(record(Type::NSEC.0, 1, nsec));
        records.extend(record(Type::NSEC3.0, 1, nsec3));
        let raw = response(5, &records);
        let packet = Packet::parse(&raw).unwrap();

        assert!(matches!(
            &packet.answers.first().unwrap().data,
            RData::Ds { key_tag: 20326, algorithm: 8, digest_type: 2, digest } if digest.len() == 32
        ));
        assert!(matches!(
            &packet.answers.get(1).unwrap().data,
            RData::Dnskey { flags: 257, protocol: 3, algorithm: 15, public_key } if public_key.len() == 32
        ));
        assert!(matches!(
            &packet.answers.get(2).unwrap().data,
            RData::Rrsig(r) if r.type_covered == Type::A && r.key_tag == 0x1234 && r.signature.len() == 64
        ));
        let RData::Nsec {
            next_domain_name,
            type_bit_maps,
        } = &packet.answers.get(3).unwrap().data
        else {
            unreachable!("expected NSEC");
        };
        assert_eq!(next_domain_name.to_string(), "next.example.com");
        assert_eq!(
            parse_nsec_type_bit_maps(type_bit_maps).unwrap(),
            vec![Type::A]
        );
        let RData::Nsec3 {
            hash_alg,
            flags,
            iterations,
            salt,
            next_hashed_owner,
            type_bit_maps,
        } = &packet.answers.get(4).unwrap().data
        else {
            unreachable!("expected NSEC3");
        };
        assert_eq!(
            (*hash_alg, *flags, *iterations, *salt, *next_hashed_owner),
            (1, 0, 5, &[0xAB, 0xCD][..], &[1, 2, 3, 4][..])
        );
        assert_eq!(
            parse_nsec_type_bit_maps(type_bit_maps).unwrap(),
            vec![Type::A]
        );
    }

    #[test]
    fn parses_https_svcb_params() {
        let mut rdata = vec![0, 1, 0]; // priority=1, target="."
        // alpn: h2, h3
        rdata.extend_from_slice(&[0, 1, 0, 6, 2, b'h', b'2', 2, b'h', b'3']);
        // port: 8443
        rdata.extend_from_slice(&[0, 3, 0, 2, 0x20, 0xFB]);
        // ipv4hint: 1.1.1.1
        rdata.extend_from_slice(&[0, 4, 0, 4, 1, 1, 1, 1]);
        // ech: 3 dummy bytes
        rdata.extend_from_slice(&[0, 5, 0, 3, 0xDE, 0xAD, 0xBE]);
        // ipv6hint: 2606:4700:4700::1111
        rdata.extend_from_slice(&[0, 6, 0, 16]);
        rdata
            .extend_from_slice(&Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111).octets());

        let raw = response(1, &record(Type::HTTPS.0, 1, &rdata));
        let packet = Packet::parse(&raw).unwrap();
        let RData::Svcb(svcb) = &packet.answers.first().unwrap().data else {
            unreachable!("expected Svcb");
        };
        assert_eq!(svcb.priority, 1);
        assert_eq!(svcb.target.to_string(), "");
        assert_eq!(svcb.params.first().unwrap().alpn(), vec!["h2", "h3"]);
        assert_eq!(svcb.params.get(1).unwrap().port(), Some(8443));
        assert_eq!(
            svcb.params.get(2).unwrap().ipv4_hints(),
            vec![Ipv4Addr::new(1, 1, 1, 1)]
        );
        assert_eq!(
            svcb.params.get(3).unwrap().ech(),
            Some(&[0xDE, 0xAD, 0xBE][..])
        );
        assert_eq!(
            svcb.params.get(4).unwrap().ipv6_hints(),
            vec![Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)]
        );
    }

    #[test]
    fn canonical_rdata_is_decompressed_and_lowercase() {
        let mut soa = b"\x02NS\xC0\x0C\x01H\xC0\x0C".to_vec();
        soa.extend_from_slice(&[7; 20]);
        let mut records = record(2, 1, b"\x02NS\xC0\x0C");
        records.extend(record(15, 1, b"\x00\x41\x02Mx\xC0\x0C"));
        records.extend(record(6, 1, &soa));
        records.extend(record(33, 1, b"\0\x41\0\x42\0\x43\x01S\xC0\x0C"));
        records.extend(record(16, 1, b"\x02AB"));
        records.extend(record(2, 1, b"\x3f")); // a name past its end
        let message = response(6, &records);
        let packet = Packet::parse(&message).unwrap();
        let canonical: Vec<_> = packet
            .answers
            .iter()
            .map(|r| r.canonical_rdata(&message))
            .collect();
        let mut soa = b"\x02ns\x07example\x03com\0\x01h\x07example\x03com\0".to_vec();
        soa.extend_from_slice(&[7; 20]);
        let expected: [&[u8]; 5] = [
            b"\x02ns\x07example\x03com\0",
            b"\x00\x41\x02mx\x07example\x03com\0",
            &soa,
            b"\0\x41\0\x42\0\x43\x01s\x07example\x03com\0",
            b"\x02AB",
        ];
        for (got, want) in canonical.iter().zip(expected) {
            assert_eq!(got.as_deref(), Ok(want));
        }
        assert!(canonical.last().unwrap().is_err());
    }

    #[test]
    fn canonical_wire_keeps_a_dot_inside_a_label() {
        let name = Name::parse(b"\x03A.b\x03com\0", 0).unwrap();
        assert_eq!(name.to_string(), "A.b.com");
        assert_eq!(name.canonical_wire(), b"\x03a.b\x03com\0");
    }

    #[test]
    fn encodes_canonical_names_lowercase() {
        assert_eq!(encode_canonical_name(".").unwrap(), vec![0]);
        assert_eq!(
            encode_canonical_name("Example.COM.").unwrap(),
            b"\x07example\x03com\x00"
        );
        assert_eq!(encode_canonical_name("a..b"), Err(Error::BadLabel));
    }
}
