//! Domain names as DNSSEC compares them: by label, not by printed form.
//! (`a.b` may be one label or two, and only the wire format can tell.)

use net_dns::encode_canonical_name;
use std::cmp::Ordering;
use std::fmt;

/// Longest encoded name, including the root (RFC 1035 §3.1).
const MAX_LEN: usize = 255;

/// A name in canonical wire format: uncompressed and in lowercase.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct DnsName(Vec<u8>);

impl DnsName {
    pub(crate) fn root() -> Self {
        Self(vec![0])
    }

    /// Encodes a dotted name; `""` and `"."` are the root.
    pub(crate) fn from_text(text: &str) -> Result<Self, String> {
        encode_canonical_name(text)
            .map(Self)
            .map_err(|e| format!("{text:?} is not a domain name: {e}"))
    }

    /// Reads an uncompressed name at the start of `bytes`, and returns it
    /// with its length there.
    pub(crate) fn from_wire(bytes: &[u8]) -> Option<(Self, usize)> {
        let mut pos = 0usize;
        loop {
            let len = usize::from(*bytes.get(pos)?);
            pos += 1 + len;
            if len > 63 || pos > MAX_LEN {
                return None;
            }
            if len == 0 {
                return Some((Self(bytes.get(..pos)?.to_ascii_lowercase()), pos));
            }
        }
    }

    pub(crate) fn wire(&self) -> &[u8] {
        &self.0
    }

    /// The labels, leftmost first, without the root.
    pub(crate) fn labels(&self) -> Vec<&[u8]> {
        let mut out = Vec::new();
        let mut rest = self.0.as_slice();
        while let Some((&len, tail)) = rest.split_first() {
            let Some((label, next)) = tail.split_at_checked(usize::from(len)) else {
                break;
            };
            if label.is_empty() {
                break;
            }
            out.push(label);
            rest = next;
        }
        out
    }

    pub(crate) fn label_count(&self) -> usize {
        self.labels().len()
    }

    pub(crate) fn is_wildcard(&self) -> bool {
        self.0.starts_with(b"\x01*")
    }

    /// The ancestor made of the last `count` labels (or the name itself).
    pub(crate) fn suffix(&self, count: usize) -> Self {
        let drop = self.label_count().saturating_sub(count);
        let skipped: usize = self.labels().iter().take(drop).map(|l| l.len() + 1).sum();
        Self(self.0.get(skipped..).unwrap_or(&[0]).to_vec())
    }

    /// The name one label up; the root is its own parent.
    pub(crate) fn parent(&self) -> Self {
        self.suffix(self.label_count().saturating_sub(1))
    }

    /// How many labels, counted from the root, both names share.
    pub(crate) fn common_labels(&self, other: &Self) -> usize {
        self.labels()
            .iter()
            .rev()
            .zip(other.labels().iter().rev())
            .take_while(|(a, b)| a == b)
            .count()
    }

    pub(crate) fn is_at_or_below(&self, ancestor: &Self) -> bool {
        self.common_labels(ancestor) == ancestor.label_count()
    }

    pub(crate) fn is_below(&self, ancestor: &Self) -> bool {
        self != ancestor && self.is_at_or_below(ancestor)
    }

    /// `*.self`, unless that is too long to exist.
    pub(crate) fn wildcard_child(&self) -> Option<Self> {
        let mut wire = b"\x01*".to_vec();
        wire.extend_from_slice(&self.0);
        (wire.len() <= MAX_LEN).then_some(Self(wire))
    }

    /// This name with the suffix `from` replaced by `to` (RFC 6672 §2.2).
    pub(crate) fn replace_suffix(&self, from: &Self, to: &Self) -> Option<Self> {
        if !self.is_below(from) {
            return None;
        }
        let keep = self.0.len().checked_sub(from.0.len())?;
        let mut wire = self.0.get(..keep)?.to_vec();
        wire.extend_from_slice(&to.0);
        (wire.len() <= MAX_LEN).then_some(Self(wire))
    }

    /// Canonical order (RFC 4034 §6.1): by label, starting from the root.
    pub(crate) fn canonical_cmp(&self, other: &Self) -> Ordering {
        self.labels().iter().rev().cmp(other.labels().iter().rev())
    }

    /// The dotted form, if it stands for exactly this name.
    pub(crate) fn to_text(&self) -> Result<String, String> {
        let text = self.to_string();
        match Self::from_text(&text) {
            Ok(same) if same == *self => Ok(text),
            _ => Err(format!("{text:?} has a label that can't be looked up")),
        }
    }
}

impl fmt::Display for DnsName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let labels = self.labels();
        if labels.is_empty() {
            return f.write_str(".");
        }
        f.write_str(&String::from_utf8_lossy(&labels.join(&b'.')))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> DnsName {
        DnsName::from_text(text).unwrap()
    }

    #[test]
    fn canonical_order_is_that_of_rfc_4034() {
        // The example of §6.1, less its escaped labels.
        let sorted = [
            "example",
            "a.example",
            "yljkjljk.a.example",
            "Z.a.example",
            "zABC.a.EXAMPLE",
            "z.example",
            "*.z.example",
        ];
        for pair in sorted.windows(2) {
            let [a, b] = pair else { unreachable!() };
            assert_eq!(name(a).canonical_cmp(&name(b)), Ordering::Less, "{a} {b}");
        }
    }

    #[test]
    fn ancestry_goes_by_label() {
        assert!(name("a.example").is_below(&name("example")));
        assert!(name("a.example").is_below(&DnsName::root()));
        assert!(!name("badexample").is_at_or_below(&name("example")));
        // One label "a.example" is not below "example".
        let (dotted, _) = DnsName::from_wire(b"\x09a.example\0").unwrap();
        assert!(!dotted.is_at_or_below(&name("example")));
        assert!(dotted.to_text().is_err());
        assert_eq!(name("a.b.c").suffix(2), name("b.c"));
        assert_eq!(name("c").parent(), DnsName::root());
        assert_eq!(
            name("x.old.test").replace_suffix(&name("old.test"), &name("new.test")),
            Some(name("x.new.test"))
        );
    }

    #[test]
    fn from_wire_rejects_malformed_names() {
        assert_eq!(DnsName::from_wire(b"\x01A\0rest"), Some((name("a"), 3)));
        assert_eq!(DnsName::from_wire(b"\x02a"), None);
        assert_eq!(DnsName::from_wire(b"\xC0\x00"), None);
        assert_eq!(DnsName::from_wire(&b"\x01a".repeat(200)), None);
    }
}
