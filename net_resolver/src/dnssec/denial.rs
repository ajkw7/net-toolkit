//! Authenticated denial of existence: what a set of verified NSEC
//! (RFC 4035 §5.4, RFC 6840 §4) or NSEC3 (RFC 5155 §8) records proves.

use super::name::DnsName;
use net_dns::{Type, parse_nsec_type_bit_maps};
use ring::digest;
use std::cmp::Ordering;

/// Zones with more hash iterations than this are treated as unsigned, as
/// RFC 9276 §3.2 allows. (Zones should use none at all.)
const MAX_NSEC3_ITERATIONS: u16 = 150;
/// The only NSEC3 hash algorithm there is.
const NSEC3_SHA1: u8 = 1;
const OPT_OUT: u8 = 1;

/// The type bitmap of a name.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Types(Vec<Type>);

impl Types {
    fn has(&self, rtype: Type) -> bool {
        self.0.contains(&rtype)
    }

    /// Seen from the parent side, where only DS and NSEC(3) are its own.
    fn is_delegation(&self) -> bool {
        self.has(Type::NS) && !self.has(Type::SOA)
    }

    /// Nothing below such a name can be judged from its zone.
    fn hides_descendants(&self) -> bool {
        self.is_delegation() || self.has(Type::DNAME)
    }

    /// Whether the name has no data of type `qtype`.
    fn deny(&self, name: &DnsName, qtype: Type) -> Result<(), String> {
        if self.has(qtype) || self.has(Type::CNAME) {
            return Err(format!("{name} has a record of the type asked for"));
        }
        if qtype == Type::DS {
            if self.has(Type::SOA) && *name != DnsName::root() {
                return Err(format!("the child side of {name} can't deny its DS"));
            }
        } else if self.is_delegation() {
            return Err(format!("the parent side of {name} can't deny its data"));
        }
        Ok(())
    }
}

/// An NSEC record whose signature has been verified.
#[derive(Debug, Clone)]
pub(crate) struct Nsec {
    owner: DnsName,
    next: DnsName,
    types: Types,
}

impl Nsec {
    pub(crate) fn parse(owner: DnsName, rdata: &[u8]) -> Option<Self> {
        let (next, len) = DnsName::from_wire(rdata)?;
        let types = Types(parse_nsec_type_bit_maps(rdata.get(len..)?).ok()?);
        Some(Self { owner, next, types })
    }

    /// Whether `name`, which must be in the zone, sorts into the gap after
    /// this record and the gap can speak for it.
    fn covers(&self, name: &DnsName) -> bool {
        let after_owner = self.owner.canonical_cmp(name) == Ordering::Less;
        // The last record of a zone points back to its start.
        let is_last = self.next.canonical_cmp(&self.owner) != Ordering::Greater;
        let before_next = name.canonical_cmp(&self.next) == Ordering::Less;
        // RFC 6840 §4.1: names below a zone cut or DNAME sort into the gap,
        // too, but aren't this zone's to deny.
        let foreign = self.types.hides_descendants() && name.is_below(&self.owner);
        after_owner && (is_last || before_next) && !foreign
    }

    /// The longest existing ancestor of a `name` that this record covers.
    fn closest_encloser(&self, name: &DnsName) -> DnsName {
        let labels = name
            .common_labels(&self.owner)
            .max(name.common_labels(&self.next));
        name.suffix(labels)
    }
}

/// An NSEC3 record whose signature has been verified.
#[derive(Debug, Clone)]
pub(crate) struct Nsec3 {
    hash: Vec<u8>,
    next: Vec<u8>,
    flags: u8,
    iterations: u16,
    salt: Vec<u8>,
    types: Types,
}

impl Nsec3 {
    /// `None` for a record that is malformed or must be ignored (§8.1, §8.2).
    pub(crate) fn parse(owner: &DnsName, zone: &DnsName, rdata: &[u8]) -> Option<Self> {
        if owner.parent() != *zone || owner == zone {
            return None;
        }
        let hash = decode_base32hex(owner.labels().first()?)?;
        let (&[algorithm, flags, it_hi, it_lo, salt_len], rest) = rdata.split_first_chunk()?;
        let (salt, rest) = rest.split_at_checked(usize::from(salt_len))?;
        let (&hash_len, rest) = rest.split_first()?;
        let (next, bitmap) = rest.split_at_checked(usize::from(hash_len))?;
        if algorithm != NSEC3_SHA1 || flags & !OPT_OUT != 0 || hash.len() != 20 || next.len() != 20
        {
            return None;
        }
        Some(Self {
            hash,
            next: next.to_vec(),
            flags,
            iterations: u16::from_be_bytes([it_hi, it_lo]),
            salt: salt.to_vec(),
            types: Types(parse_nsec_type_bit_maps(bitmap).ok()?),
        })
    }

    fn covers(&self, hash: &[u8]) -> bool {
        let (owner, next) = (self.hash.as_slice(), self.next.as_slice());
        if next <= owner {
            hash > owner || hash < next
        } else {
            owner < hash && hash < next
        }
    }
}

fn decode_base32hex(label: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(label.len() * 5 / 8);
    let (mut bits, mut count) = (0u32, 0u32);
    for &c in label {
        let value = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'v' => c - b'a' + 10,
            _ => return None,
        };
        bits = (bits << 5) | u32::from(value);
        count += 5;
        if count >= 8 {
            count -= 8;
            out.push(((bits >> count) & 0xFF) as u8);
        }
    }
    Some(out)
}

/// RFC 5155 §5.
pub(super) fn nsec3_hash(name: &DnsName, salt: &[u8], iterations: u16) -> Vec<u8> {
    let mut value = name.wire().to_vec();
    for _ in 0..=iterations {
        value.extend_from_slice(salt);
        value = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, &value)
            .as_ref()
            .to_vec();
    }
    value
}

/// How strong a successful proof is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Proof {
    /// The denial is authenticated.
    Secure,
    /// It leaves room for an unsigned delegation (NSEC3 opt-out), or the
    /// zone's parameters are beyond what is supported.
    Insecure,
}

/// What a zone says about a name when it has no DS record for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoDs {
    /// There is a delegation, to an unsigned zone.
    UnsignedDelegation,
    /// An unsigned delegation may exist without being listed.
    MaybeUnsigned,
    /// The name belongs to this same zone.
    SameZone,
    /// Neither the name nor anything below it exists.
    NoSuchName,
}

/// The verified denial records of one zone in one response.
#[derive(Debug)]
pub(crate) enum Denial {
    Nsec(Vec<Nsec>),
    Nsec3(Nsec3Set),
    /// Verified NSEC3 records with too many iterations to evaluate.
    TooManyIterations,
}

impl Denial {
    /// Picks the kind that is there; a zone uses only one at a time.
    pub(crate) fn new(zone: &DnsName, nsec: Vec<Nsec>, nsec3: Vec<Nsec3>) -> Self {
        let Some(first) = nsec3.first() else {
            return Self::Nsec(nsec);
        };
        if !nsec.is_empty() {
            return Self::Nsec(nsec);
        }
        if first.iterations > MAX_NSEC3_ITERATIONS {
            return Self::TooManyIterations;
        }
        // §8.2: all records of a proof have the same parameters.
        let (salt, iterations) = (first.salt.clone(), first.iterations);
        Self::Nsec3(Nsec3Set {
            zone: zone.clone(),
            records: nsec3
                .into_iter()
                .filter(|r| r.salt == salt && r.iterations == iterations)
                .collect(),
            salt,
            iterations,
        })
    }

    /// Proves that `name` doesn't exist and no wildcard stands in for it.
    pub(crate) fn no_such_name(&self, name: &DnsName) -> Result<Proof, String> {
        match self {
            Self::TooManyIterations => Ok(Proof::Insecure),
            Self::Nsec(records) => {
                let gap = covering(records, name)?;
                if gap.next.is_below(name) {
                    return Err(format!("{name} exists, as an empty non-terminal"));
                }
                if let Some(wildcard) = gap.closest_encloser(name).wildcard_child() {
                    covering(records, &wildcard)?;
                }
                Ok(Proof::Secure)
            }
            Self::Nsec3(set) => {
                let (encloser, gap) = set.closest_encloser(name)?;
                if let Some(wildcard) = encloser.wildcard_child() {
                    set.covering(&wildcard)?;
                }
                Ok(strength(gap))
            }
        }
    }

    /// Proves that `name` exists but has no data of type `qtype`, or that
    /// this is so for the wildcard that stands in for it.
    pub(crate) fn no_data(&self, name: &DnsName, qtype: Type) -> Result<Proof, String> {
        if qtype == Type::DS {
            match self.no_ds(name)? {
                NoDs::UnsignedDelegation | NoDs::SameZone => return Ok(Proof::Secure),
                NoDs::MaybeUnsigned => return Ok(Proof::Insecure),
                NoDs::NoSuchName => {}
            }
        }
        match self {
            Self::TooManyIterations => Ok(Proof::Insecure),
            Self::Nsec(records) => {
                if let Some(own) = records.iter().find(|r| r.owner == *name) {
                    return own.types.deny(name, qtype).map(|()| Proof::Secure);
                }
                let gap = covering(records, name)?;
                if gap.next.is_below(name) {
                    return Ok(Proof::Secure); // an empty non-terminal
                }
                let wildcard = gap.closest_encloser(name).wildcard_child();
                records
                    .iter()
                    .find(|r| Some(&r.owner) == wildcard.as_ref())
                    .ok_or_else(|| format!("{name} is denied altogether, not just the type"))?
                    .types
                    .deny(name, qtype)
                    .map(|()| Proof::Secure)
            }
            Self::Nsec3(set) => {
                if let Some(own) = set.matching(name) {
                    return own.types.deny(name, qtype).map(|()| Proof::Secure);
                }
                let (encloser, gap) = set.closest_encloser(name)?;
                let wildcard = encloser.wildcard_child().and_then(|w| set.matching(&w));
                if let Some(wildcard) = wildcard {
                    wildcard.types.deny(name, qtype)?;
                    return Ok(strength(gap));
                }
                // An empty non-terminal with only unsigned delegations
                // below it has no record of its own.
                match strength(gap) {
                    Proof::Secure => Err(format!("{name} is denied altogether, not just the type")),
                    Proof::Insecure => Ok(Proof::Insecure),
                }
            }
        }
    }

    /// Proves that `name` itself doesn't exist, so that a wildcard with
    /// `labels` labels below the root (not counting `*`) applies to it.
    pub(crate) fn wildcard_applies(&self, name: &DnsName, labels: usize) -> Result<Proof, String> {
        match self {
            Self::TooManyIterations => Ok(Proof::Insecure),
            Self::Nsec(records) => {
                let gap = covering(records, name)?;
                if gap.next.is_below(name) || gap.closest_encloser(name).label_count() != labels {
                    return Err(format!(
                        "a closer match than the wildcard exists for {name}"
                    ));
                }
                Ok(Proof::Secure)
            }
            // §8.8: the wildcard's signature already shows its parent exists.
            Self::Nsec3(set) => set.covering(&name.suffix(labels + 1)).map(strength),
        }
    }

    /// Finds out why `name` has no DS record.
    pub(crate) fn no_ds(&self, name: &DnsName) -> Result<NoDs, String> {
        let at_name = |types: &Types| {
            // A CNAME is in the way of an answer but denies a DS as well.
            if types.has(Type::DS) {
                return Err(format!("{name} does have a DS record"));
            }
            if types.has(Type::SOA) {
                return Err(format!("the child side of {name} can't deny its DS"));
            }
            Ok(if types.has(Type::NS) {
                NoDs::UnsignedDelegation
            } else {
                NoDs::SameZone
            })
        };
        match self {
            Self::TooManyIterations => Ok(NoDs::MaybeUnsigned),
            Self::Nsec(records) => {
                if let Some(own) = records.iter().find(|r| r.owner == *name) {
                    return at_name(&own.types);
                }
                let gap = covering(records, name)?;
                Ok(if gap.next.is_below(name) {
                    NoDs::SameZone
                } else {
                    NoDs::NoSuchName
                })
            }
            Self::Nsec3(set) => {
                if let Some(own) = set.matching(name) {
                    return at_name(&own.types);
                }
                let (_, gap) = set.closest_encloser(name)?;
                Ok(match strength(gap) {
                    Proof::Secure => NoDs::NoSuchName,
                    Proof::Insecure => NoDs::MaybeUnsigned,
                })
            }
        }
    }
}

fn covering<'a>(records: &'a [Nsec], name: &DnsName) -> Result<&'a Nsec, String> {
    records
        .iter()
        .find(|r| r.covers(name))
        .ok_or_else(|| format!("no NSEC record denies {name}"))
}

fn strength(gap: &Nsec3) -> Proof {
    if gap.flags & OPT_OUT != 0 {
        Proof::Insecure
    } else {
        Proof::Secure
    }
}

/// NSEC3 records sharing one set of parameters.
#[derive(Debug)]
pub(crate) struct Nsec3Set {
    zone: DnsName,
    records: Vec<Nsec3>,
    salt: Vec<u8>,
    iterations: u16,
}

impl Nsec3Set {
    fn matching(&self, name: &DnsName) -> Option<&Nsec3> {
        let hash = nsec3_hash(name, &self.salt, self.iterations);
        self.records.iter().find(|r| r.hash == hash)
    }

    fn covering(&self, name: &DnsName) -> Result<&Nsec3, String> {
        let hash = nsec3_hash(name, &self.salt, self.iterations);
        self.records
            .iter()
            .find(|r| r.covers(&hash))
            .ok_or_else(|| format!("no NSEC3 record denies {name}"))
    }

    /// The closest encloser proof (§8.3) for a `name` without a record of
    /// its own: its longest existing ancestor, and the record that denies
    /// the name one label longer.
    fn closest_encloser(&self, name: &DnsName) -> Result<(DnsName, &Nsec3), String> {
        let zone_labels = self.zone.label_count();
        for labels in (zone_labels..name.label_count()).rev() {
            let candidate = name.suffix(labels);
            let Some(record) = self.matching(&candidate) else {
                continue;
            };
            if record.types.hides_descendants() {
                return Err(format!("{candidate} can't deny names below it"));
            }
            let gap = self.covering(&name.suffix(labels + 1))?;
            return Ok((candidate, gap));
        }
        Err(format!("no NSEC3 record for any ancestor of {name}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> DnsName {
        DnsName::from_text(text).unwrap()
    }

    fn nsec(owner: &str, next: &str, types: &[Type]) -> Nsec {
        Nsec {
            owner: name(owner),
            next: name(next),
            types: Types(types.to_vec()),
        }
    }

    fn denial(records: &[Nsec]) -> Denial {
        Denial::new(&name("example"), records.to_vec(), Vec::new())
    }

    #[test]
    fn nsec3_hash_matches_rfc_5155_appendix_a() {
        let hash = nsec3_hash(&name("example"), &[0xAA, 0xBB, 0xCC, 0xDD], 12);
        let expected = decode_base32hex(b"0p9mhaveqvm6t7vbl5lop2u3t2rp3tom").unwrap();
        assert_eq!(hash, expected);
        let hash = nsec3_hash(&name("*.w.example"), &[0xAA, 0xBB, 0xCC, 0xDD], 12);
        let expected = decode_base32hex(b"r53bq7cc2uvmubfu5ocmm6pers9tk9en").unwrap();
        assert_eq!(hash, expected);
    }

    #[test]
    fn an_nxdomain_needs_the_wildcard_denied_too() {
        let gap = nsec("b.example", "d.example", &[Type::A]);
        let start = nsec("example", "b.example", &[Type::SOA, Type::NS]);
        assert!(
            denial(std::slice::from_ref(&gap))
                .no_such_name(&name("c.example"))
                .is_err()
        );
        assert_eq!(
            denial(&[gap, start]).no_such_name(&name("c.example")),
            Ok(Proof::Secure)
        );
    }

    #[test]
    fn a_zone_cut_does_not_deny_what_is_below_it() {
        let cut = nsec("sub.example", "z.example", &[Type::NS]);
        let start = nsec("example", "sub.example", &[Type::SOA, Type::NS]);
        let proof = denial(&[cut, start]);
        assert!(proof.no_such_name(&name("www.sub.example")).is_err());
        assert!(proof.no_data(&name("sub.example"), Type::A).is_err());
        assert_eq!(
            proof.no_ds(&name("sub.example")),
            Ok(NoDs::UnsignedDelegation)
        );
        let dname = nsec("sub.example", "z.example", &[Type::DNAME]);
        assert!(denial(&[dname]).no_ds(&name("www.sub.example")).is_err());
    }

    #[test]
    fn no_data_goes_by_the_types_listed() {
        let own = denial(&[nsec("a.example", "b.example", &[Type::A])]);
        assert_eq!(
            own.no_data(&name("a.example"), Type::AAAA),
            Ok(Proof::Secure)
        );
        assert!(own.no_data(&name("a.example"), Type::A).is_err());
        assert!(own.no_data(&name("ab.example"), Type::AAAA).is_err());
        let alias = denial(&[nsec("a.example", "b.example", &[Type::CNAME])]);
        assert!(alias.no_data(&name("a.example"), Type::A).is_err());
        let apex = denial(&[nsec("example", "b.example", &[Type::NS, Type::SOA])]);
        assert!(apex.no_ds(&name("example")).is_err());
        assert_eq!(apex.no_data(&name("example"), Type::A), Ok(Proof::Secure));
        // "x.example" has no records but one below it does.
        let gap = denial(&[nsec("a.example", "y.x.example", &[Type::A])]);
        assert_eq!(gap.no_data(&name("x.example"), Type::A), Ok(Proof::Secure));
        assert!(gap.no_such_name(&name("x.example")).is_err());
        assert_eq!(gap.no_ds(&name("x.example")), Ok(NoDs::SameZone));
    }

    #[test]
    fn a_wildcard_applies_only_without_a_closer_match() {
        let gap = denial(&[nsec("a.example", "z.example", &[Type::A])]);
        assert_eq!(
            gap.wildcard_applies(&name("b.example"), 1),
            Ok(Proof::Secure)
        );
        assert!(gap.wildcard_applies(&name("x.a.example"), 1).is_err());
        assert!(gap.wildcard_applies(&name("zz.example"), 1).is_err());
        // The data of "*.example" doesn't help a name whose type it lacks.
        let start = nsec("example", "*.example", &[Type::SOA, Type::NS]);
        let wild = nsec("*.example", "z.example", &[Type::A]);
        let proof = denial(&[start, wild]);
        assert_eq!(
            proof.no_data(&name("b.example"), Type::AAAA),
            Ok(Proof::Secure)
        );
        assert!(proof.no_data(&name("b.example"), Type::A).is_err());
    }

    #[test]
    fn the_last_nsec_wraps_around() {
        let last = denial(&[nsec("y.example", "example", &[Type::A])]);
        assert_eq!(last.no_ds(&name("z.example")), Ok(NoDs::NoSuchName));
        assert!(last.no_ds(&name("b.example")).is_err());
    }

    /// NSEC3 records for `names` in the zone `example`, as a full chain.
    fn nsec3_chain(names: &[(&str, &[Type])], flags: u8, iterations: u16) -> Denial {
        let mut hashed: Vec<_> = names
            .iter()
            .map(|(n, types)| (nsec3_hash(&name(n), b"s", iterations), types.to_vec()))
            .collect();
        hashed.sort_by(|a, b| a.0.cmp(&b.0));
        let mut next: Vec<_> = hashed.iter().map(|(h, _)| h.clone()).collect();
        next.rotate_left(1);
        let records = hashed
            .into_iter()
            .zip(next)
            .map(|((hash, types), next)| Nsec3 {
                hash,
                next,
                flags,
                iterations,
                salt: b"s".to_vec(),
                types: Types(types),
            })
            .collect();
        Denial::new(&name("example"), Vec::new(), records)
    }

    const APEX: (&str, &[Type]) = ("example", &[Type::SOA, Type::NS]);

    #[test]
    fn nsec3_proofs() {
        let zone = [
            APEX,
            ("a.example", &[Type::A][..]),
            ("sub.example", &[Type::NS]),
        ];
        let proof = nsec3_chain(&zone, 0, 2);
        assert_eq!(proof.no_such_name(&name("b.example")), Ok(Proof::Secure));
        assert!(proof.no_such_name(&name("a.example")).is_err());
        assert!(proof.no_such_name(&name("www.sub.example")).is_err());
        assert_eq!(
            proof.no_data(&name("a.example"), Type::MX),
            Ok(Proof::Secure)
        );
        assert!(proof.no_data(&name("a.example"), Type::A).is_err());
        assert!(proof.no_data(&name("b.example"), Type::A).is_err());
        assert!(proof.no_data(&name("sub.example"), Type::A).is_err());
        assert_eq!(
            proof.no_ds(&name("sub.example")),
            Ok(NoDs::UnsignedDelegation)
        );
        assert_eq!(proof.no_ds(&name("a.example")), Ok(NoDs::SameZone));
        assert_eq!(proof.no_ds(&name("b.example")), Ok(NoDs::NoSuchName));
        assert_eq!(
            proof.wildcard_applies(&name("b.example"), 1),
            Ok(Proof::Secure)
        );
        assert!(proof.wildcard_applies(&name("a.example"), 1).is_err());

        let wild = nsec3_chain(&[APEX, ("*.example", &[Type::A])], 0, 0);
        assert!(wild.no_such_name(&name("b.example")).is_err());
        assert_eq!(
            wild.no_data(&name("b.example"), Type::MX),
            Ok(Proof::Secure)
        );
        assert!(wild.no_data(&name("b.example"), Type::A).is_err());
    }

    #[test]
    fn nsec3_opt_out_and_iterations_weaken_the_proof() {
        let opt_out = nsec3_chain(&[APEX], OPT_OUT, 0);
        assert_eq!(
            opt_out.no_such_name(&name("b.example")),
            Ok(Proof::Insecure)
        );
        assert!(matches!(
            opt_out.no_ds(&name("b.example")),
            Ok(NoDs::MaybeUnsigned)
        ));
        let slow = nsec3_chain(&[APEX], 0, MAX_NSEC3_ITERATIONS + 1);
        assert!(matches!(
            slow.no_such_name(&name("b.example")),
            Ok(Proof::Insecure)
        ));
        let limit = nsec3_chain(&[APEX], 0, MAX_NSEC3_ITERATIONS);
        assert_eq!(limit.no_such_name(&name("b.example")), Ok(Proof::Secure));
    }

    #[test]
    fn unusable_nsec3_records_are_ignored() {
        let zone = name("example");
        let owner = name("0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example");
        let mut rdata = vec![1, 0, 0, 0, 0, 20];
        rdata.extend_from_slice(&[7; 20]);
        assert!(Nsec3::parse(&owner, &zone, &rdata).is_some());
        assert!(Nsec3::parse(&name("x.example"), &zone, &rdata).is_none());
        assert!(Nsec3::parse(&owner, &name("other"), &rdata).is_none());
        assert!(Nsec3::parse(&zone, &zone, &rdata).is_none());
        for (at, value) in [(0usize, 2u8), (1, 2), (5, 19), (4, 200)] {
            let mut bad = rdata.clone();
            *bad.get_mut(at).unwrap() = value;
            assert!(Nsec3::parse(&owner, &zone, &bad).is_none(), "byte {at}");
        }
    }
}
