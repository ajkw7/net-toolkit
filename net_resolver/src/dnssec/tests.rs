//! Validation against made-up zones with generated keys. Signatures are
//! made here from the RFC's description, not with the code under test.

use super::denial::nsec3_hash;
use super::*;
use crate::error::ResolverError;
use crate::message::{DnsResponse, parse_dns_response};
use net_dns::ResponseCode;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair};
use std::cell::RefCell;
use std::collections::BTreeSet;

const NOW: u32 = 1_700_000_000;
const TTL: u32 = 300;

const A: u16 = 1;
const NS: u16 = 2;
const CNAME: u16 = 5;
const SOA: u16 = 6;
const MX: u16 = 15;
const DNAME: u16 = 39;
const DS: u16 = 43;
const RRSIG: u16 = 46;
const NSEC: u16 = 47;
const DNSKEY: u16 = 48;
const NSEC3: u16 = 50;

fn name(text: &str) -> DnsName {
    DnsName::from_text(text).unwrap()
}

#[derive(Clone)]
struct Rr {
    owner: Vec<u8>,
    rtype: u16,
    ttl: u32,
    rdata: Vec<u8>,
}

fn rr(owner: &str, rtype: u16, rdata: &[u8]) -> Rr {
    Rr {
        owner: name(owner).wire().to_vec(),
        rtype,
        ttl: TTL,
        rdata: rdata.to_vec(),
    }
}

fn a(owner: &str) -> Rr {
    rr(owner, A, &[192, 0, 2, 1])
}

fn cname(owner: &str, target: &str) -> Rr {
    rr(owner, CNAME, name(target).wire())
}

fn bitmap(types: &[u16]) -> Vec<u8> {
    let mut bits = [0u8; 32];
    for t in types {
        *bits.get_mut(usize::from(t / 8)).unwrap() |= 0x80 >> (t % 8);
    }
    [&[0, 32], bits.as_slice()].concat()
}

fn nsec(owner: &str, next: &str, types: &[u16]) -> Rr {
    rr(owner, NSEC, &[name(next).wire(), &bitmap(types)].concat())
}

fn base32hex(bytes: &[u8]) -> String {
    let bits: String = bytes.iter().map(|b| format!("{b:08b}")).collect();
    let digits: Vec<char> = "0123456789abcdefghijklmnopqrstuv".chars().collect();
    bits.as_bytes()
        .chunks(5)
        .map(|c| usize::from_str_radix(std::str::from_utf8(c).unwrap(), 2).unwrap())
        .map(|i| digits.get(i).unwrap())
        .collect()
}

/// An NSEC3 record for `owner` whose gap reaches around to itself, so that
/// it denies every other name.
fn nsec3(owner: &str, zone: &str, flags: u8, iterations: u16, types: &[u16]) -> Rr {
    let hash = nsec3_hash(&name(owner), b"", iterations);
    let [hi, lo] = iterations.to_be_bytes();
    let rdata = [&[1, flags, hi, lo, 0, 20], hash.as_slice(), &bitmap(types)].concat();
    rr(&format!("{}.{zone}", base32hex(&hash)), NSEC3, &rdata)
}

struct Zone {
    name: String,
    keypair: Ed25519KeyPair,
}

/// How to sign, if not the usual way.
#[derive(Clone, Copy)]
struct How {
    inception: u32,
    expiration: u32,
    labels: Option<u8>,
}

const USUAL: How = How {
    inception: NOW - 60,
    expiration: NOW + 86_400,
    labels: None,
};

impl Zone {
    fn new(name: &str) -> Self {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Self {
            name: name.to_string(),
            keypair: Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap(),
        }
    }

    fn key(&self) -> Rr {
        let public = self.keypair.public_key().as_ref();
        rr(&self.name, DNSKEY, &[&[1, 1, 3, 15], public].concat())
    }

    fn tag(&self) -> u16 {
        compute_key_tag(257, 3, 15, self.keypair.public_key().as_ref())
    }

    fn digest(&self) -> Vec<u8> {
        let data = [name(&self.name).wire(), &self.key().rdata].concat();
        digest::digest(&digest::SHA256, &data).as_ref().to_vec()
    }

    fn ds(&self) -> Rr {
        let [hi, lo] = self.tag().to_be_bytes();
        let rdata = [&[hi, lo, 15, 2], self.digest().as_slice()].concat();
        rr(&self.name, DS, &rdata)
    }

    fn anchor(&self) -> TrustAnchor {
        TrustAnchor {
            zone: self.name.clone(),
            key_tag: self.tag(),
            algorithm: 15,
            digest_type: 2,
            digest: self.digest(),
        }
    }

    fn sign_how(&self, set: &[Rr], how: How) -> Vec<Rr> {
        let first = set.first().unwrap();
        let (owner, _) = DnsName::from_wire(&first.owner).unwrap();
        let star = u8::from(owner.is_wildcard());
        let own_labels = u8::try_from(owner.label_count()).unwrap() - star;
        let labels = how.labels.unwrap_or(own_labels);
        let mut rdata = first.rtype.to_be_bytes().to_vec();
        rdata.extend([15, labels]);
        for field in [first.ttl, how.expiration, how.inception] {
            rdata.extend(field.to_be_bytes());
        }
        rdata.extend(self.tag().to_be_bytes());
        rdata.extend(name(&self.name).wire());

        let signed_owner = if labels < own_labels {
            owner.suffix(usize::from(labels)).wildcard_child().unwrap()
        } else {
            owner
        };
        let mut data = rdata.clone();
        let unique: BTreeSet<_> = set.iter().map(|r| r.rdata.clone()).collect();
        for item in unique {
            data.extend(signed_owner.wire());
            data.extend(first.rtype.to_be_bytes());
            data.extend([0, 1]);
            data.extend(first.ttl.to_be_bytes());
            data.extend(u16::try_from(item.len()).unwrap().to_be_bytes());
            data.extend(item);
        }
        rdata.extend(self.keypair.sign(&data).as_ref());
        let mut signed = set.to_vec();
        signed.push(Rr {
            owner: first.owner.clone(),
            rtype: RRSIG,
            ttl: first.ttl,
            rdata,
        });
        signed
    }

    fn sign(&self, set: &[Rr]) -> Vec<Rr> {
        self.sign_how(set, USUAL)
    }

    fn soa(&self) -> Vec<Rr> {
        let root = name(".");
        let mut rdata = [root.wire(), root.wire()].concat();
        for n in [1u32, 2, 3, 4, 60] {
            rdata.extend(n.to_be_bytes());
        }
        self.sign(&[rr(&self.name, SOA, &rdata)])
    }

    /// The authority section of a denial: SOA and the given records.
    fn denial(&self, records: &[Rr]) -> Vec<Rr> {
        let mut out = self.soa();
        for record in records {
            out.extend(self.sign(std::slice::from_ref(record)));
        }
        out
    }
}

fn response(q: &str, qtype: u16, rcode: u8, answers: &[Rr], authority: &[Rr]) -> DnsResponse {
    let raw = message(q, qtype, rcode, answers, authority);
    parse_dns_response(&raw, 0, q, qtype).unwrap()
}

fn message(q: &str, qtype: u16, rcode: u8, answers: &[Rr], authority: &[Rr]) -> Vec<u8> {
    let mut m = vec![0, 0, 0x81, 0x80 | rcode, 0, 1];
    for section in [answers, authority, &[]] {
        m.extend(u16::try_from(section.len()).unwrap().to_be_bytes());
    }
    m.extend(name(q).wire());
    m.extend(qtype.to_be_bytes());
    m.extend([0, 1]);
    for r in answers.iter().chain(authority) {
        m.extend(&r.owner);
        m.extend(r.rtype.to_be_bytes());
        m.extend([0, 1]);
        m.extend(r.ttl.to_be_bytes());
        m.extend(u16::try_from(r.rdata.len()).unwrap().to_be_bytes());
        m.extend(&r.rdata);
    }
    m
}

/// The root, `test` below it, and there the signed zones `bank.test` and
/// `evil.test`, the unsigned `plain.test`, and nothing else.
struct World {
    root: Zone,
    test: Zone,
    bank: Zone,
    evil: Zone,
    infrastructure: HashMap<(String, u16), DnsResponse>,
    asked: RefCell<Vec<String>>,
}

impl World {
    fn new() -> Self {
        let mut world = Self {
            root: Zone::new("."),
            test: Zone::new("test"),
            bank: Zone::new("bank.test"),
            evil: Zone::new("evil.test"),
            infrastructure: HashMap::new(),
            asked: RefCell::default(),
        };
        let mut facts = Vec::new();
        for (parent, zone) in [
            (&world.root, &world.test),
            (&world.test, &world.bank),
            (&world.test, &world.evil),
        ] {
            let ds = parent.sign(&[zone.ds()]);
            facts.push(response(&zone.name, DS, 0, &ds, &[]));
        }
        for zone in [&world.root, &world.test, &world.bank, &world.evil] {
            facts.push(response(
                &zone.name,
                DNSKEY,
                0,
                &zone.sign(&[zone.key()]),
                &[],
            ));
        }
        let cut = nsec("plain.test", "test", &[NS, RRSIG, NSEC]);
        facts.push(response(
            "plain.test",
            DS,
            0,
            &[],
            &world.test.denial(&[cut]),
        ));
        let own = nsec("www.bank.test", "bank.test", &[A]);
        let own = world.bank.denial(&[own]);
        facts.push(response("www.bank.test", DS, 0, &[], &own));
        for fact in facts {
            world.set(fact);
        }
        world
    }

    fn set(&mut self, response: DnsResponse) {
        let name = name(&response.name).to_string();
        self.infrastructure.insert((name, response.qtype), response);
    }

    fn validate_with(
        &self,
        response: &DnsResponse,
        limits: ValidationLimits,
        cache: &ZoneCache,
    ) -> Result<validate::Validated, ResolverError> {
        let anchors = [self.root.anchor()];
        let fetch = |name: &str, qtype: u16| {
            self.asked.borrow_mut().push(format!("{name}/{qtype}"));
            let known = self.infrastructure.get(&(name.to_string(), qtype));
            known
                .cloned()
                .ok_or(ResolverError::DnsRcode(ResponseCode::SERVFAIL))
        };
        Validator::new(&anchors, NOW, limits, cache, fetch).validate(response)
    }

    fn check(&self, response: &DnsResponse) -> Result<DnssecStatus, String> {
        self.validate_with(response, ValidationLimits::default(), &ZoneCache::default())
            .map(|v| v.response.dnssec_status)
            .map_err(|e| match e {
                ResolverError::DnssecFailed(reason) => reason,
                other => format!("not a verdict: {other}"),
            })
    }

    #[track_caller]
    fn assert_bogus(&self, response: &DnsResponse, reason: &str) {
        let result = self.check(response);
        assert!(
            result.as_ref().is_err_and(|e| e.contains(reason)),
            "expected {reason:?}, got {result:?}"
        );
    }
}

const SECURE: Result<DnssecStatus, String> = Ok(DnssecStatus::Secure);
const INSECURE: Result<DnssecStatus, String> = Ok(DnssecStatus::Insecure);

fn positive(owner: &str, answers: &[Rr]) -> DnsResponse {
    response(owner, A, 0, answers, &[])
}

#[test]
fn a_signed_answer_is_secure() {
    let w = World::new();
    let signed = w.bank.sign(&[a("www.bank.test")]);
    assert_eq!(w.check(&positive("www.bank.test", &signed)), SECURE);
    let asked = w.asked.borrow().join(" ");
    assert_eq!(asked, "./48 test/43 test/48 bank.test/43 bank.test/48");
}

#[test]
fn the_signer_must_be_the_zone_of_the_name() {
    let w = World::new();
    // A validly signed zone vouches for a name that isn't in it.
    let forged = w.evil.sign(&[a("www.bank.test")]);
    w.assert_bogus(&positive("www.bank.test", &forged), "zone bank.test");
    // A name that only looks like it's below the signer.
    let forged = w.bank.sign(&[a("evilbank.test")]);
    let mut w2 = World::new();
    let gap = nsec("evil.test", "plain.test", &[NS, DS]);
    w2.set(response(
        "evilbank.test",
        DS,
        0,
        &[],
        &w2.test.denial(&[gap]),
    ));
    w2.assert_bogus(&positive("evilbank.test", &forged), "zone test is signed");
    // A key that isn't a zone's: "www.bank.test" isn't delegated.
    let fake = Zone::new("www.bank.test");
    let forged = fake.sign(&[a("www.bank.test")]);
    w.assert_bogus(&positive("www.bank.test", &forged), "is not a zone");
}

#[test]
fn stripped_signatures_are_noticed() {
    let w = World::new();
    w.assert_bogus(
        &positive("www.bank.test", &[a("www.bank.test")]),
        "no usable signature, but zone bank.test is signed",
    );
    w.assert_bogus(&response("www.bank.test", 28, 0, &[], &[]), "not proven");
    w.assert_bogus(&response("www.bank.test", A, 3, &[], &[]), "not proven");
}

#[test]
fn signatures_have_a_validity_period() {
    let w = World::new();
    let sign = |inception, expiration| {
        let how = How {
            inception,
            expiration,
            ..USUAL
        };
        positive(
            "www.bank.test",
            &w.bank.sign_how(&[a("www.bank.test")], how),
        )
    };
    w.assert_bogus(&sign(NOW - 100, NOW - 1), "expired");
    w.assert_bogus(&sign(NOW + 1, NOW + 100), "not valid yet");
    assert_eq!(w.check(&sign(NOW, NOW)), SECURE);
}

#[test]
fn a_swapped_or_altered_answer_is_bogus() {
    let w = World::new();
    let mut altered = w.bank.sign(&[a("www.bank.test")]);
    altered.first_mut().unwrap().rdata = vec![6, 6, 6, 6];
    w.assert_bogus(&positive("www.bank.test", &altered), "signature is wrong");
    // Validly signed, but for another name than the one asked about.
    let other = w.bank.sign(&[a("other.bank.test")]);
    w.assert_bogus(&positive("www.bank.test", &other), "not proven");
}

#[test]
fn unvalidated_records_are_dropped() {
    let w = World::new();
    let mut answers = w.bank.sign(&[a("www.bank.test")]);
    // Prints like the real name, but is a different one.
    let mut lookalike = a("www.bank.test");
    lookalike.owner = b"\x08www.bank\x04test\0".to_vec();
    lookalike.rdata = vec![6, 6, 6, 6];
    answers.push(lookalike);
    let validated = w
        .validate_with(
            &positive("www.bank.test", &answers),
            ValidationLimits::default(),
            &ZoneCache::default(),
        )
        .unwrap();
    assert_eq!(
        validated.response.extract_a().unwrap(),
        [std::net::Ipv4Addr::new(192, 0, 2, 1)]
    );
}

#[test]
fn names_in_rdata_are_canonicalized() {
    let w = World::new();
    let mx = |host: &[u8]| rr("bank.test", MX, &[&[0, 10], host].concat());
    let mut signed = w.bank.sign(&[mx(name("mx.bank.test").wire())]);
    // Sent compressed (offset 12 is the question's name) and in capitals.
    signed.first_mut().unwrap().rdata = b"\x00\x0A\x02MX\xC0\x0C".to_vec();
    assert_eq!(w.check(&response("bank.test", MX, 0, &signed, &[])), SECURE);
}

#[test]
fn sets_are_signed_in_canonical_order_without_duplicates() {
    let w = World::new();
    let ip = |last| rr("www.bank.test", A, &[192, 0, 2, last]);
    let mut signed = w.bank.sign(&[ip(1), ip(2), ip(3)]);
    signed.swap(0, 2);
    signed.push(ip(2));
    // A resolver counts the TTL down; the original one is signed.
    for record in &mut signed {
        record.ttl = 5;
    }
    assert_eq!(w.check(&positive("www.bank.test", &signed)), SECURE);
    // Leaving one out is noticed.
    signed.retain(|r| r.rtype != A || r.rdata.last() != Some(&3));
    w.assert_bogus(&positive("www.bank.test", &signed), "signature is wrong");
}

#[test]
fn an_unsigned_zone_needs_a_proof_to_be_insecure() {
    let mut w = World::new();
    let plain = positive("www.plain.test", &[a("www.plain.test")]);
    assert_eq!(w.check(&plain), INSECURE);

    // A signed NSEC that has nothing to do with the name.
    let unrelated = nsec("a.test", "b.test", &[NS]);
    let forged = w.test.denial(&[unrelated]);
    w.set(response("bank.test", DS, 0, &[], &forged));
    let stripped = positive("bank.test", &[a("bank.test")]);
    w.assert_bogus(&stripped, "doesn't prove that bank.test is unsigned");
    // The right one, but unsigned.
    let cut = nsec("bank.test", "evil.test", &[NS]);
    w.set(response("bank.test", DS, 0, &[], &[cut]));
    w.assert_bogus(&stripped, "doesn't prove that bank.test is unsigned");
    // One of a zone that isn't its parent.
    let cut = nsec("bank.test", "evil.test", &[NS]);
    w.set(response("bank.test", DS, 0, &[], &w.evil.denial(&[cut])));
    w.assert_bogus(&stripped, "doesn't prove that bank.test is unsigned");
    // The child's own record, which never lists a DS.
    let apex = nsec("bank.test", "www.bank.test", &[NS, SOA, DNSKEY]);
    w.set(response("bank.test", DS, 0, &[], &w.bank.denial(&[apex])));
    w.assert_bogus(&stripped, "doesn't prove that bank.test is unsigned");
    // The real one, which says that there is a DS.
    let truth = nsec("bank.test", "evil.test", &[NS, DS]);
    w.set(response("bank.test", DS, 0, &[], &w.test.denial(&[truth])));
    w.assert_bogus(&stripped, "does have a DS record");
}

#[test]
fn a_zone_signed_with_the_wrong_key_is_bogus() {
    let mut w = World::new();
    let impostor = Zone::new("bank.test");
    let keys = impostor.sign(&[impostor.key()]);
    w.set(response("bank.test", DNSKEY, 0, &keys, &[]));
    let forged = positive("www.bank.test", &impostor.sign(&[a("www.bank.test")]));
    w.assert_bogus(&forged, "no DNSKEY of zone bank.test matches");
    // Adding a key to the set doesn't help: the real one must sign it.
    let both = [w.bank.key(), impostor.key()];
    let keys = impostor.sign(&both);
    w.set(response("bank.test", DNSKEY, 0, &keys, &[]));
    assert!(w.check(&forged).is_err());
}

#[test]
fn unsupported_algorithms_and_digests_count_as_unsigned() {
    let mut w = World::new();
    let answer = positive("bank.test", &w.bank.sign(&[a("bank.test")]));
    for (at, value) in [(2usize, 16u8), (3, 3)] {
        let mut ds = w.bank.ds();
        *ds.rdata.get_mut(at).unwrap() = value;
        w.set(response("bank.test", DS, 0, &w.test.sign(&[ds]), &[]));
        assert_eq!(w.check(&answer), INSECURE);
    }
    // Next to a supported one, they change nothing.
    let mut other = w.bank.ds();
    *other.rdata.get_mut(2).unwrap() = 16;
    let both = w.test.sign(&[other, w.bank.ds()]);
    w.set(response("bank.test", DS, 0, &both, &[]));
    assert_eq!(w.check(&answer), SECURE);
}

#[test]
fn a_sha1_digest_is_ignored_next_to_a_better_one() {
    let ds = |digest_type| Ds {
        key_tag: 1,
        algorithm: 8,
        digest_type,
        digest: vec![digest_type],
    };
    assert_eq!(Ds::usable(vec![ds(1), ds(2)]), [ds(2)]);
    assert_eq!(Ds::usable(vec![ds(1)]), [ds(1)]);
    assert!(Ds::usable(vec![ds(3)]).is_empty());
}

#[test]
fn denials_must_fit_the_question() {
    let w = World::new();
    let apex = nsec("bank.test", "m.bank.test", &[A, SOA, NS]);
    let middle = nsec("m.bank.test", "bank.test", &[A]);
    let ask = |qname: &str, qtype, rcode, records: &[Rr]| {
        response(qname, qtype, rcode, &[], &w.bank.denial(records))
    };
    let all = [apex.clone(), middle.clone()];
    assert_eq!(w.check(&ask("x.bank.test", A, 3, &all)), SECURE);
    assert_eq!(w.check(&ask("m.bank.test", MX, 0, &all)), SECURE);
    // The name exists; the type exists; an irrelevant record; the wildcard
    // left open; NODATA for a name that doesn't exist at all.
    w.assert_bogus(&ask("m.bank.test", A, 3, &all), "not proven");
    w.assert_bogus(&ask("m.bank.test", A, 0, &all), "not proven");
    w.assert_bogus(
        &ask("a.bank.test", A, 3, std::slice::from_ref(&middle)),
        "not proven",
    );
    w.assert_bogus(&ask("x.bank.test", A, 3, &[middle]), "not proven");
    w.assert_bogus(&ask("x.bank.test", A, 0, &all), "not proven");

    // The parent's record at the cut denies nothing in the child zone.
    let cut = nsec("bank.test", "evil.test", &[NS, DS]);
    let forged = response("www.bank.test", A, 3, &[], &w.test.denial(&[cut]));
    w.assert_bogus(&forged, "not proven");
}

#[test]
fn nsec3_denials() {
    let w = World::new();
    let apex = |flags, iterations| nsec3("bank.test", "bank.test", flags, iterations, &[SOA, NS]);
    let ask = |rcode, record| response("x.bank.test", A, rcode, &[], &w.bank.denial(&[record]));
    assert_eq!(w.check(&ask(3, apex(0, 1))), SECURE);
    w.assert_bogus(&ask(0, apex(0, 1)), "not proven");
    assert_eq!(w.check(&ask(3, apex(1, 0))), INSECURE); // opt-out
    assert_eq!(w.check(&ask(3, apex(0, 151))), INSECURE);
    // The hash of another zone's apex.
    let foreign = nsec3("evil.test", "bank.test", 0, 1, &[SOA, NS]);
    w.assert_bogus(&ask(3, foreign), "not proven");
    // Too many iterations are no excuse if the record isn't even signed.
    let unsigned = response("x.bank.test", A, 3, &[], &[apex(0, 151)]);
    assert!(w.check(&unsigned).is_err());
}

#[test]
fn wildcard_answers_need_proof_that_the_name_is_free() {
    let w = World::new();
    let how = How {
        labels: Some(2),
        ..USUAL
    };
    let answers = w.bank.sign_how(&[a("x.bank.test")], how);
    let ask = |authority: &[Rr]| response("x.bank.test", A, 0, &answers, authority);
    let gap = nsec("m.bank.test", "bank.test", &[A]);
    assert_eq!(w.check(&ask(&w.bank.denial(&[gap]))), SECURE);
    w.assert_bogus(&ask(&[]), "comes from a wildcard");
    let taken = nsec("x.bank.test", "bank.test", &[A]);
    w.assert_bogus(&ask(&w.bank.denial(&[taken])), "comes from a wildcard");
    // A wildcard above the signer's own zone.
    let how = How {
        labels: Some(1),
        ..USUAL
    };
    let above = w.bank.sign_how(&[a("x.bank.test")], how);
    w.assert_bogus(&positive("x.bank.test", &above), "impossible label count");
}

#[test]
fn aliases_are_followed_across_zones() {
    let mut w = World::new();
    let alias = |target| w.bank.sign(&[cname("www.bank.test", target)]);
    let ask = |answers: &[Rr]| positive("www.bank.test", answers);

    let there = [alias("evil.test"), w.evil.sign(&[a("evil.test")])].concat();
    assert_eq!(w.check(&ask(&there)), SECURE);
    let there = [alias("plain.test"), vec![a("plain.test")]].concat();
    assert_eq!(w.check(&ask(&there)), INSECURE);
    // Stripped or forged at either end.
    let there = [alias("evil.test"), vec![a("evil.test")]].concat();
    w.assert_bogus(&ask(&there), "zone evil.test is signed");
    let there = [
        w.evil.sign(&[cname("www.bank.test", "evil.test")]),
        w.evil.sign(&[a("evil.test")]),
    ]
    .concat();
    w.assert_bogus(&ask(&there), "zone bank.test is signed");
    let there = [
        alias("evil.test"),
        w.evil.sign(&[cname("evil.test", "www.bank.test")]),
    ]
    .concat();
    w.assert_bogus(&ask(&there), "loop");

    // The target's records missing from the response are asked for.
    let alone = ask(&alias("evil.test"));
    w.set(positive("evil.test", &w.evil.sign(&[a("evil.test")])));
    let validated = w
        .validate_with(&alone, ValidationLimits::default(), &ZoneCache::default())
        .unwrap();
    assert_eq!(validated.response.dnssec_status, DnssecStatus::Secure);
    assert_eq!(validated.response.extract_a().unwrap().len(), 1);
}

#[test]
fn a_dname_vouches_for_the_cname_made_from_it() {
    let w = World::new();
    let dname = rr("old.bank.test", DNAME, name("evil.test").wire());
    let ask = |target| {
        let mut answers = w.bank.sign(std::slice::from_ref(&dname));
        answers.push(cname("www.old.bank.test", target));
        answers.extend(w.evil.sign(&[a("www.evil.test")]));
        answers.extend(w.evil.sign(&[a("other.evil.test")]));
        positive("www.old.bank.test", &answers)
    };
    assert_eq!(w.check(&ask("www.evil.test")), SECURE);
    w.assert_bogus(&ask("other.evil.test"), "contradicts");
}

#[test]
fn work_is_limited() {
    let w = World::new();
    let signed = w.bank.sign(&[a("www.bank.test")]);
    let try_with = |response: &DnsResponse, limits| {
        w.validate_with(response, limits, &ZoneCache::default())
            .unwrap_err()
            .to_string()
    };
    let few_queries = ValidationLimits {
        max_queries: 4,
        ..ValidationLimits::default()
    };
    let error = try_with(&positive("www.bank.test", &signed), few_queries);
    assert!(error.contains("too many queries"), "{error}");
    let few_checks = ValidationLimits {
        max_crypto_checks: 7,
        ..ValidationLimits::default()
    };
    let error = try_with(&positive("www.bank.test", &signed), few_checks);
    assert!(error.contains("too many signature checks"), "{error}");
    // Many signatures that all name the right key and are all wrong.
    let mut many = vec![a("www.bank.test")];
    for i in 0..100 {
        let mut sig = signed.last().unwrap().clone();
        *sig.rdata.last_mut().unwrap() ^= i + 1;
        many.push(sig);
    }
    let error = try_with(
        &positive("www.bank.test", &many),
        ValidationLimits::default(),
    );
    assert!(error.contains("too many signatures to try"), "{error}");
}

#[test]
fn authenticated_zones_are_remembered() {
    let w = World::new();
    let cache = ZoneCache::default();
    let signed = positive("www.bank.test", &w.bank.sign(&[a("www.bank.test")]));
    for _ in 0..2 {
        w.validate_with(&signed, ValidationLimits::default(), &cache)
            .unwrap();
    }
    assert_eq!(w.asked.borrow().len(), 5);
}

#[test]
fn a_name_without_an_anchor_above_it_is_not_accepted() {
    let w = World::new();
    let anchors = [w.bank.anchor()];
    let cache = ZoneCache::default();
    let signed = positive("evil.test", &w.evil.sign(&[a("evil.test")]));
    let fetch = |_: &str, _: u16| unreachable!("there is nothing to start from");
    let mut validator = Validator::new(&anchors, NOW, ValidationLimits::default(), &cache, fetch);
    let error = validator.validate(&signed).unwrap_err().to_string();
    assert!(error.contains("no trust anchor"), "{error}");
}

#[test]
fn unusable_keys_are_rejected() {
    let public = [7u8; 32];
    let parse = |flags: u16, protocol, algorithm| {
        let [hi, lo] = flags.to_be_bytes();
        Key::parse(&[&[hi, lo, protocol, algorithm], public.as_slice()].concat())
    };
    assert!(parse(256, 3, 15).is_some());
    assert!(parse(257, 3, 15).is_some());
    assert!(parse(0, 3, 15).is_none()); // not a zone key
    assert!(parse(257 | 0x80, 3, 15).is_none()); // revoked
    assert!(parse(257, 2, 15).is_none());
    assert!(parse(257, 3, 5).is_none()); // RSA/SHA-1
}

#[test]
fn ecdsa_signatures_verify() {
    let rng = SystemRandom::new();
    let algorithm = &signature::ECDSA_P256_SHA256_FIXED_SIGNING;
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(algorithm, &rng).unwrap();
    let pair = EcdsaKeyPair::from_pkcs8(algorithm, pkcs8.as_ref(), &rng).unwrap();
    let point = pair.public_key().as_ref().get(1..).unwrap();
    let key = Key::parse(&[&[1, 0, 3, 13], point].concat()).unwrap();
    let sig = pair.sign(&rng, b"data").unwrap();
    assert!(verify_signature(&key, b"data", sig.as_ref()));
    assert!(!verify_signature(&key, b"date", sig.as_ref()));
}

#[test]
fn key_tag_and_digest_match_rfc_8080() {
    // RFC 8080 §6.1, first example: DNSKEY 257 3 15
    // l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4= and its DS, 3613 15 2.
    let public = [
        0x97, 0x4d, 0x96, 0xa2, 0x2d, 0x22, 0x4b, 0xc0, 0x1a, 0xdb, 0x91, 0x50, 0x91, 0x47, 0x7d,
        0x44, 0xcc, 0xd9, 0x1c, 0x9a, 0x41, 0xa1, 0x14, 0x30, 0x01, 0x01, 0x17, 0xd5, 0x2c, 0x59,
        0x24, 0x0e,
    ];
    let key = Key::parse(&[&[1, 1, 3, 15], public.as_slice()].concat()).unwrap();
    assert_eq!(key.tag, 3613);
    let digest = [
        0x3a, 0xa5, 0xab, 0x37, 0xef, 0xce, 0x57, 0xf7, 0x37, 0xfc, 0x16, 0x27, 0x01, 0x3f, 0xee,
        0x07, 0xbd, 0xf2, 0x41, 0xbd, 0x10, 0xf3, 0xb1, 0x96, 0x4a, 0xb5, 0x5c, 0x78, 0xe7, 0x9a,
        0x30, 0x4b,
    ];
    let ds = Ds {
        key_tag: 3613,
        algorithm: 15,
        digest_type: 2,
        digest: digest.to_vec(),
    };
    assert!(ds.matches(&name("example.com"), &key));
    assert!(!ds.matches(&name("example.net"), &key));
}

#[test]
fn truncated_records_do_not_panic() {
    let w = World::new();
    let gap = nsec("m.bank.test", "bank.test", &[A]);
    let authority = [
        w.bank.denial(&[gap]),
        vec![nsec3("bank.test", "bank.test", 0, 1, &[SOA])],
    ]
    .concat();
    let base = response(
        "www.bank.test",
        A,
        0,
        &w.bank.sign(&[a("www.bank.test")]),
        &authority,
    );
    let count = base.answers.len() + base.authority.len();
    for at in 0..count {
        for len in 0..80 {
            let mut cut = base.clone();
            let record = cut.answers.iter_mut().chain(&mut cut.authority).nth(at);
            record.unwrap().canonical_rdata.truncate(len);
            let _ = w.check(&cut);
        }
    }
}

/// Responses of a signed zone `example.com` valid right now, for testing
/// [`crate::Resolver`]: its anchor, its keys, a signed and an unsigned answer.
pub(crate) fn signed_example() -> (TrustAnchor, [Vec<u8>; 3]) {
    let zone = Zone::new("example.com");
    let now = current_unix_secs();
    let how = How {
        inception: now - 60,
        expiration: now + 3600,
        labels: None,
    };
    let keys = zone.sign_how(&[zone.key()], how);
    let signed = zone.sign_how(&[a("example.com")], how);
    (
        zone.anchor(),
        [
            message("example.com", DNSKEY, 0, &keys, &[]),
            message("example.com", A, 0, &signed, &[]),
            message("example.com", A, 0, &[a("example.com")], &[]),
        ],
    )
}
