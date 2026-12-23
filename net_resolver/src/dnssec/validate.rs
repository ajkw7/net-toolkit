//! The walk from a trust anchor to an answer.

use super::denial::{Denial, NoDs, Nsec, Nsec3, Proof};
use super::name::DnsName;
use super::{DnssecStatus, Ds, Key, RrSet, TrustAnchor, ValidationLimits, verify_signature};
use crate::error::ResolverError;
use crate::message::{DnsRecord, DnsResponse};
use net_dns::{ResponseCode, Type};
use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Most aliases followed, as in `DnsResponse::extract_a`.
const MAX_ALIASES: usize = 8;
/// Most signatures tried for one RRset. Honest ones need one or two.
const MAX_ATTEMPTS_PER_SET: u32 = 8;
/// Longest time a zone's keys, or its being unsigned, are remembered.
const MAX_ZONE_TTL: u32 = 3600;
const MAX_CACHED_ZONES: usize = 4096;

/// A signed zone and its authenticated keys.
#[derive(Debug, PartialEq, Eq)]
struct Zone {
    name: DnsName,
    keys: Vec<Key>,
}

/// What an authenticated zone says about a name below it.
#[derive(Debug, Clone)]
enum Cut {
    /// A signed zone starts there.
    Zone(Arc<Zone>),
    /// A zone starts there that is unsigned, or as good as.
    Unsigned,
    /// The name is part of the same zone.
    SameZone,
    /// There is nothing at the name nor below it.
    NoSuchName,
}

/// Where a walk ended.
#[derive(Debug, Clone)]
enum Trust {
    Signed(Arc<Zone>),
    Unsigned,
}

/// Remembers authenticated zones between validations. They don't depend on
/// the upstream they came from.
#[derive(Debug, Default)]
pub(crate) struct ZoneCache(Mutex<HashMap<DnsName, (Cut, Instant)>>);

impl ZoneCache {
    fn get(&self, name: &DnsName) -> Option<Cut> {
        let zones = self.0.lock().ok()?;
        let (cut, expires) = zones.get(name)?;
        (Instant::now() < *expires).then(|| cut.clone())
    }

    fn insert(&self, name: DnsName, cut: Cut, ttl: u32) {
        let now = Instant::now();
        let ttl = Duration::from_secs(u64::from(ttl.min(MAX_ZONE_TTL)));
        let (Ok(mut zones), Some(expires)) = (self.0.lock(), now.checked_add(ttl)) else {
            return;
        };
        if zones.len() >= MAX_CACHED_ZONES {
            zones.retain(|_, (_, expires)| now < *expires);
            if zones.len() >= MAX_CACHED_ZONES {
                zones.clear();
            }
        }
        zones.insert(name, (cut, expires));
    }

    pub(crate) fn clear(&self) {
        if let Ok(mut zones) = self.0.lock() {
            zones.clear();
        }
    }
}

/// A validated response.
#[derive(Debug)]
pub(crate) struct Validated {
    /// The response, reduced to the records that were validated.
    pub(crate) response: DnsResponse,
    /// Seconds after which it must be validated again.
    pub(crate) valid_for: u32,
}

/// The result of verifying one RRset.
struct Verified {
    ttl: u32,
    /// The label count of the wildcard's parent, if it came from a wildcard.
    wildcard: Option<usize>,
}

/// What has been accepted so far.
struct Accepted {
    answers: Vec<DnsRecord>,
    authority: Vec<DnsRecord>,
    ttl: u32,
    unsigned: bool,
}

impl Accepted {
    fn add_answer(&mut self, set: &RrSet<'_>) {
        self.answers.extend(copy(set));
    }
}

fn copy(set: &RrSet<'_>) -> impl Iterator<Item = DnsRecord> {
    let all = set.records.iter().chain(&set.signature_records);
    all.map(|&r| r.clone()).collect::<Vec<_>>().into_iter()
}

fn bogus(reason: impl Into<String>) -> ResolverError {
    ResolverError::DnssecFailed(reason.into())
}

/// Validates one response, fetching what else is needed with `fetch`.
pub(crate) struct Validator<'a, F> {
    anchors: &'a [TrustAnchor],
    now: u32,
    cache: &'a ZoneCache,
    /// Looks up a name and type at the upstream that gave the response.
    fetch: F,
    queries_left: u32,
    checks_left: u32,
    /// Like `cache`, but also for records that may not be cached.
    seen: HashMap<DnsName, Cut>,
}

impl<'a, F> Validator<'a, F>
where
    F: FnMut(&str, u16) -> Result<DnsResponse, ResolverError>,
{
    pub(crate) fn new(
        anchors: &'a [TrustAnchor],
        now: u32,
        limits: ValidationLimits,
        cache: &'a ZoneCache,
        fetch: F,
    ) -> Self {
        Self {
            anchors,
            now,
            cache,
            fetch,
            queries_left: limits.max_queries,
            checks_left: limits.max_crypto_checks,
            seen: HashMap::new(),
        }
    }

    /// Validates `response` as the answer to its question.
    ///
    /// # Errors
    /// Returns [`ResolverError::DnssecFailed`] if the response is bogus or a
    /// limit was reached, or the error of a query that failed.
    pub(crate) fn validate(&mut self, response: &DnsResponse) -> Result<Validated, ResolverError> {
        let qtype = response.qtype;
        if qtype == Type::RRSIG.0 {
            return Err(bogus("RRSIG records are not signed themselves"));
        }
        let mut current = DnsName::from_text(&response.name).map_err(bogus)?;
        let mut source = Cow::Borrowed(response);
        let mut asked = current.clone();
        let mut visited = vec![current.clone()];
        let mut accepted = Accepted {
            answers: Vec::new(),
            authority: Vec::new(),
            ttl: u32::MAX,
            unsigned: false,
        };
        loop {
            let answers = RrSet::group(&source.answers);
            let wanted: Vec<_> = answers
                .iter()
                .filter(|s| s.owner == current && (s.rtype == qtype || qtype == Type::ANY.0))
                .collect();
            if !wanted.is_empty() {
                if source.rcode == ResponseCode::NXDOMAIN {
                    return Err(bogus(format!("{current} has data despite NXDOMAIN")));
                }
                for set in wanted {
                    self.accept_positive(set, &source.authority, &mut accepted)?;
                }
                break;
            }
            if let Some(target) =
                self.follow_alias(&current, &answers, &source.authority, &mut accepted)?
            {
                if visited.contains(&target) || visited.len() > MAX_ALIASES {
                    return Err(bogus("the aliases form a loop or are too many"));
                }
                visited.push(target.clone());
                current = target;
                continue;
            }
            if current != asked && !can_deny(&source.authority, &current) {
                // The upstream didn't say what it knows about the target.
                let next = self.query(&current, qtype)?;
                drop(answers);
                source = Cow::Owned(next);
                asked = current.clone();
                continue;
            }
            self.accept_negative(&current, &source, &mut accepted)?;
            break;
        }
        let min_ttl = accepted.answers.iter().map(|r| r.ttl).min().unwrap_or(0);
        Ok(Validated {
            valid_for: accepted.ttl,
            response: DnsResponse {
                name: response.name.clone(),
                qtype,
                rcode: source.rcode,
                authoritative: response.authoritative,
                authenticated_data: response.authenticated_data,
                min_ttl: min_ttl.min(accepted.ttl),
                answers: accepted.answers,
                authority: accepted.authority,
                additional: Vec::new(),
                dnssec_status: if accepted.unsigned {
                    DnssecStatus::Insecure
                } else {
                    DnssecStatus::Secure
                },
            },
        })
    }

    /// Accepts `set`, or fails if it should be signed and isn't.
    fn accept_positive(
        &mut self,
        set: &RrSet<'_>,
        authority: &[DnsRecord],
        accepted: &mut Accepted,
    ) -> Result<(), ResolverError> {
        let rtype = Type(set.rtype);
        let signers = signers_for(set.signatures.iter().map(|s| &s.signer), &set.owner, rtype);
        let what = format!("{} type {}", set.owner, set.rtype);
        let Some(signer) = signers.first() else {
            return match self.trust_for(&zone_search(&set.owner, rtype))? {
                Trust::Unsigned => {
                    accepted.unsigned = true;
                    accepted.add_answer(set);
                    Ok(())
                }
                Trust::Signed(zone) => Err(bogus(format!(
                    "{what} has no usable signature, but zone {} is signed",
                    zone.name
                ))),
            };
        };
        match self.trust_in_signer(signer)? {
            Trust::Unsigned => accepted.unsigned = true,
            Trust::Signed(zone) => {
                let verified = self.verify(set, &zone)?;
                accepted.ttl = accepted.ttl.min(verified.ttl);
                if let Some(labels) = verified.wildcard {
                    let denial = self.denial(authority, &zone, accepted)?;
                    let proof = denial
                        .wildcard_applies(&set.owner, labels)
                        .map_err(|e| bogus(format!("{what} comes from a wildcard: {e}")))?;
                    accepted.unsigned |= proof != Proof::Secure;
                }
            }
        }
        accepted.add_answer(set);
        Ok(())
    }

    /// Accepts the CNAME or DNAME that redirects `name`, if there is one,
    /// and returns the target.
    fn follow_alias(
        &mut self,
        name: &DnsName,
        answers: &[RrSet<'_>],
        authority: &[DnsRecord],
        accepted: &mut Accepted,
    ) -> Result<Option<DnsName>, ResolverError> {
        let cname = answers
            .iter()
            .find(|s| s.owner == *name && s.rtype == Type::CNAME.0);
        let dname = answers
            .iter()
            .find(|s| s.rtype == Type::DNAME.0 && name.is_below(&s.owner));
        if let Some(dname) = dname {
            // The CNAME that comes with it is unsigned, but follows from it.
            let target = single_target(dname)?;
            let target = name
                .replace_suffix(&dname.owner, &target)
                .ok_or_else(|| bogus(format!("the DNAME for {name} makes it too long")))?;
            self.accept_positive(dname, authority, accepted)?;
            if let Some(cname) = cname {
                if single_target(cname)? != target {
                    return Err(bogus(format!("the CNAME of {name} contradicts its DNAME")));
                }
                accepted.add_answer(cname);
            }
            return Ok(Some(target));
        }
        let Some(cname) = cname else {
            return Ok(None);
        };
        let target = single_target(cname)?;
        self.accept_positive(cname, authority, accepted)?;
        Ok(Some(target))
    }

    /// Accepts that there is no answer for `name`, or fails if that should
    /// be proven and isn't.
    fn accept_negative(
        &mut self,
        name: &DnsName,
        source: &DnsResponse,
        accepted: &mut Accepted,
    ) -> Result<(), ResolverError> {
        let qtype = Type(source.qtype);
        let sets = RrSet::group(&source.authority);
        let signatures = sets.iter().flat_map(|s| &s.signatures);
        let signers = signers_for(signatures.map(|s| &s.signer), name, qtype);
        let trust = match signers.first() {
            Some(signer) => self.trust_in_signer(signer)?,
            None => self.trust_for(&zone_search(name, qtype))?,
        };
        let zone = match trust {
            Trust::Signed(zone) => zone,
            Trust::Unsigned => {
                accepted.unsigned = true;
                accepted.authority.extend(source.authority.iter().cloned());
                return Ok(());
            }
        };
        // The SOA record decides how long the denial is cached.
        if let Some(soa) = sets
            .iter()
            .find(|s| s.owner == zone.name && s.rtype == Type::SOA.0)
        {
            let verified = self.verify(soa, &zone)?;
            accepted.ttl = accepted.ttl.min(verified.ttl);
            accepted.authority.extend(copy(soa));
        }
        let denial = self.denial(&source.authority, &zone, accepted)?;
        let proof = if source.rcode == ResponseCode::NXDOMAIN {
            denial.no_such_name(name)
        } else {
            denial.no_data(name, qtype)
        };
        let proof = proof.map_err(|e| {
            bogus(format!(
                "the {} for {name} type {} is not proven: {e}",
                source.rcode, qtype.0
            ))
        })?;
        accepted.unsigned |= proof != Proof::Secure;
        Ok(())
    }

    /// Verifies the NSEC and NSEC3 records of `zone` among `authority`.
    /// Those that aren't signed properly prove nothing and are left out.
    fn denial(
        &mut self,
        authority: &[DnsRecord],
        zone: &Zone,
        accepted: &mut Accepted,
    ) -> Result<Denial, ResolverError> {
        let (mut nsec, mut nsec3) = (Vec::new(), Vec::new());
        for set in RrSet::group(authority) {
            if set.rtype != Type::NSEC.0 && set.rtype != Type::NSEC3.0 {
                continue;
            }
            if !set.signatures.iter().any(|s| s.signer == zone.name) {
                continue;
            }
            let verified = match self.verify(&set, zone) {
                Ok(verified) => verified,
                Err(_) if self.checks_left > 0 => continue,
                Err(e) => return Err(e),
            };
            let [record] = set.records.as_slice() else {
                continue;
            };
            // One that was expanded from a wildcard says nothing true.
            if verified.wildcard.is_some() {
                continue;
            }
            let rdata = &record.canonical_rdata;
            if set.rtype == Type::NSEC.0 {
                nsec.extend(Nsec::parse(set.owner.clone(), rdata));
            } else {
                nsec3.extend(Nsec3::parse(&set.owner, &zone.name, rdata));
            }
            accepted.ttl = accepted.ttl.min(verified.ttl);
            accepted.authority.extend(copy(&set));
        }
        Ok(Denial::new(&zone.name, nsec, nsec3))
    }

    /// Verifies that `zone` signed `set` (RFC 4035 §5.3).
    fn verify(&mut self, set: &RrSet<'_>, zone: &Zone) -> Result<Verified, ResolverError> {
        let what = format!("{} type {}", set.owner, set.rtype);
        let mut reason = format!("no signature by zone {}", zone.name);
        let mut attempts = 0;
        for rrsig in set.signatures.iter().filter(|s| s.signer == zone.name) {
            let signed_owner = match set.check_metadata(rrsig, self.now) {
                Ok(owner) => owner,
                Err(e) => {
                    reason = e;
                    continue;
                }
            };
            reason = "no key of the zone matches the signature".to_string();
            for key in &zone.keys {
                if key.tag != rrsig.key_tag || key.algorithm != rrsig.algorithm {
                    continue;
                }
                attempts += 1;
                if attempts > MAX_ATTEMPTS_PER_SET {
                    return Err(bogus(format!("{what} has too many signatures to try")));
                }
                self.count_check()?;
                let data = set.signed_data(rrsig, &signed_owner).map_err(bogus)?;
                if !verify_signature(key, &data, &rrsig.signature) {
                    reason = "the signature is wrong".to_string();
                    continue;
                }
                let ttl = set.records.iter().map(|r| r.ttl).min().unwrap_or(0);
                return Ok(Verified {
                    ttl: ttl
                        .min(rrsig.original_ttl)
                        .min(rrsig.expiration.wrapping_sub(self.now)),
                    wildcard: (signed_owner != set.owner).then_some(usize::from(rrsig.labels)),
                });
            }
        }
        Err(bogus(format!("{what}: {reason}")))
    }

    /// Establishes trust in the zone called `signer`.
    fn trust_in_signer(&mut self, signer: &DnsName) -> Result<Trust, ResolverError> {
        let trust = self.trust_for(signer)?;
        match &trust {
            Trust::Signed(zone) if zone.name != *signer => Err(bogus(format!(
                "signer {signer} is not a zone, it is part of {}",
                zone.name
            ))),
            _ => Ok(trust),
        }
    }

    /// Walks down to the zone that `name` is in.
    fn trust_for(&mut self, name: &DnsName) -> Result<Trust, ResolverError> {
        let mut zone = self.anchored_zone(name)?;
        for labels in zone.name.label_count() + 1..=name.label_count() {
            match self.cut(&zone, &name.suffix(labels))? {
                Cut::Zone(child) => zone = child,
                Cut::Unsigned => return Ok(Trust::Unsigned),
                Cut::SameZone => {}
                Cut::NoSuchName => break,
            }
        }
        Ok(Trust::Signed(zone))
    }

    /// The zone of the closest trust anchor above `name`.
    fn anchored_zone(&mut self, name: &DnsName) -> Result<Arc<Zone>, ResolverError> {
        let mut closest: Option<(DnsName, Vec<Ds>)> = None;
        for anchor in self.anchors {
            let zone = DnsName::from_text(&anchor.zone).map_err(bogus)?;
            let ds = Ds {
                key_tag: anchor.key_tag,
                algorithm: anchor.algorithm,
                digest_type: anchor.digest_type,
                digest: anchor.digest.clone(),
            };
            if !name.is_at_or_below(&zone) {
                continue;
            }
            match &mut closest {
                Some((best, anchors)) if *best == zone => anchors.push(ds),
                Some((best, _)) if best.label_count() > zone.label_count() => {}
                _ => closest = Some((zone, vec![ds])),
            }
        }
        let (zone, anchors) =
            closest.ok_or_else(|| bogus(format!("no trust anchor is above {name}")))?;
        if let Some(Cut::Zone(zone)) = self.known(&zone) {
            return Ok(zone);
        }
        let (keys, ttl) = self.fetch_keys(&zone, &Ds::usable(anchors))?;
        self.remember(zone, Cut::Zone(Arc::clone(&keys)), ttl);
        Ok(keys)
    }

    fn known(&self, name: &DnsName) -> Option<Cut> {
        self.seen
            .get(name)
            .cloned()
            .or_else(|| self.cache.get(name))
    }

    fn remember(&mut self, name: DnsName, cut: Cut, ttl: u32) {
        self.seen.insert(name.clone(), cut.clone());
        if ttl > 0 {
            self.cache.insert(name, cut, ttl);
        }
    }

    /// Finds out from `parent`, the zone right above, what `child` is.
    fn cut(&mut self, parent: &Zone, child: &DnsName) -> Result<Cut, ResolverError> {
        if let Some(cut) = self.known(child) {
            return Ok(cut);
        }
        let response = self.query(child, Type::DS.0)?;
        let mut accepted = Accepted {
            answers: Vec::new(),
            authority: Vec::new(),
            ttl: u32::MAX,
            unsigned: false,
        };
        let cut = self.evaluate_cut(parent, child, &response, &mut accepted)?;
        self.remember(child.clone(), cut.clone(), accepted.ttl);
        Ok(cut)
    }

    fn evaluate_cut(
        &mut self,
        parent: &Zone,
        child: &DnsName,
        response: &DnsResponse,
        accepted: &mut Accepted,
    ) -> Result<Cut, ResolverError> {
        let answers = RrSet::group(&response.answers);
        if let Some(set) = answers
            .iter()
            .find(|s| s.owner == *child && s.rtype == Type::DS.0)
        {
            let verified = self.verify(set, parent)?;
            if verified.wildcard.is_some() {
                return Err(bogus(format!("the DS of {child} comes from a wildcard")));
            }
            let records = set.records.iter();
            let records = records.filter_map(|r| Ds::parse(&r.canonical_rdata));
            let usable = Ds::usable(records.collect());
            accepted.ttl = verified.ttl;
            if usable.is_empty() {
                return Ok(Cut::Unsigned);
            }
            let (zone, ttl) = self.fetch_keys(child, &usable)?;
            accepted.ttl = accepted.ttl.min(ttl);
            return Ok(Cut::Zone(zone));
        }
        // An alias in the parent zone: no other zone can start there.
        let dname = answers
            .iter()
            .find(|s| s.rtype == Type::DNAME.0 && child.is_below(&s.owner));
        if let Some(dname) = dname {
            accepted.ttl = self.verify(dname, parent)?.ttl;
            return Ok(Cut::NoSuchName);
        }
        let cname = answers
            .iter()
            .find(|s| s.owner == *child && s.rtype == Type::CNAME.0);
        if let Some(cname) = cname {
            let verified = self.verify(cname, parent)?;
            accepted.ttl = verified.ttl;
            let Some(labels) = verified.wildcard else {
                return Ok(Cut::SameZone);
            };
            let denial = self.denial(&response.authority, parent, accepted)?;
            let proof = denial.wildcard_applies(child, labels);
            return match proof.map_err(|e| bogus(format!("the DS of {child}: {e}")))? {
                Proof::Secure => Ok(Cut::NoSuchName),
                Proof::Insecure => Ok(Cut::Unsigned),
            };
        }
        let denial = self.denial(&response.authority, parent, accepted)?;
        let absence = denial.no_ds(child).map_err(|e| {
            bogus(format!(
                "zone {} doesn't prove that {child} is unsigned: {e}",
                parent.name
            ))
        })?;
        Ok(match absence {
            NoDs::UnsignedDelegation | NoDs::MaybeUnsigned => Cut::Unsigned,
            NoDs::SameZone => Cut::SameZone,
            NoDs::NoSuchName => Cut::NoSuchName,
        })
    }

    /// Fetches the keys of `zone` and authenticates them (RFC 4035 §5.2):
    /// one of `trusted` must match a key that signed the whole set.
    fn fetch_keys(
        &mut self,
        name: &DnsName,
        trusted: &[Ds],
    ) -> Result<(Arc<Zone>, u32), ResolverError> {
        let response = self.query(name, Type::DNSKEY.0)?;
        let sets = RrSet::group(&response.answers);
        let set = sets
            .iter()
            .find(|s| s.owner == *name && s.rtype == Type::DNSKEY.0)
            .ok_or_else(|| bogus(format!("zone {name} should have DNSKEY records")))?;
        let records = set.records.iter();
        let keys: Vec<_> = records
            .filter_map(|r| Key::parse(&r.canonical_rdata))
            .collect();
        let mut reason = format!("no DNSKEY of zone {name} matches its DS record or anchor");
        for ds in trusted {
            for key in &keys {
                if key.tag != ds.key_tag || key.algorithm != ds.algorithm {
                    continue;
                }
                self.count_check()?;
                if !ds.matches(name, key) {
                    continue;
                }
                let entry = Zone {
                    name: name.clone(),
                    keys: vec![key.clone()],
                };
                match self.verify(set, &entry) {
                    Ok(verified) => {
                        let name = name.clone();
                        return Ok((Arc::new(Zone { name, keys }), verified.ttl));
                    }
                    Err(ResolverError::DnssecFailed(e)) => reason = e,
                    Err(e) => return Err(e),
                }
            }
        }
        Err(bogus(reason))
    }

    fn query(&mut self, name: &DnsName, qtype: u16) -> Result<DnsResponse, ResolverError> {
        self.queries_left = self
            .queries_left
            .checked_sub(1)
            .ok_or_else(|| bogus("validation needs too many queries"))?;
        (self.fetch)(&name.to_text().map_err(bogus)?, qtype)
    }

    fn count_check(&mut self) -> Result<(), ResolverError> {
        self.checks_left = self
            .checks_left
            .checked_sub(1)
            .ok_or_else(|| bogus("validation needs too many signature checks"))?;
        Ok(())
    }
}

/// The name to walk down to when looking for the zone `owner` is in. A DS
/// record belongs to the parent's side of a zone cut.
fn zone_search(owner: &DnsName, rtype: Type) -> DnsName {
    if rtype == Type::DS {
        owner.parent()
    } else {
        owner.clone()
    }
}

/// The signers that could be the zone `owner` is in, deepest first.
fn signers_for<'s>(
    signers: impl Iterator<Item = &'s DnsName>,
    owner: &DnsName,
    rtype: Type,
) -> Vec<DnsName> {
    let limit = zone_search(owner, rtype);
    let mut signers: Vec<_> = signers
        .filter(|s| limit.is_at_or_below(s))
        .cloned()
        .collect();
    signers.sort_by_key(|s| Reverse(s.label_count()));
    signers.dedup();
    signers
}

/// Whether `authority` has signed denial records from a zone above `name`.
fn can_deny(authority: &[DnsRecord], name: &DnsName) -> bool {
    RrSet::group(authority).iter().any(|s| {
        (s.rtype == Type::NSEC.0 || s.rtype == Type::NSEC3.0)
            && s.signatures
                .iter()
                .any(|sig| name.is_at_or_below(&sig.signer))
    })
}

fn single_target(set: &RrSet<'_>) -> Result<DnsName, ResolverError> {
    let mut targets = set.records.iter().map(|r| &r.canonical_rdata);
    let first = targets.next();
    if targets.any(|t| Some(t) != first) {
        return Err(bogus(format!("{} has several aliases", set.owner)));
    }
    first
        .and_then(|rdata| DnsName::from_wire(rdata))
        .map(|(target, _)| target)
        .ok_or_else(|| bogus(format!("{} has a malformed alias", set.owner)))
}
