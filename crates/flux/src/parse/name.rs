//! Owned DNS name text that keeps typical names inline, so building, cloning, and hashing
//! observation records and qname view keys does not allocate per message.

use std::borrow::Borrow;
use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::ops::Deref;

const INLINE_CAP: usize = 62;

#[derive(Clone)]
pub struct DnsName(Repr);

#[derive(Clone)]
enum Repr {
    /// `buf[..len]` is always valid UTF-8: it is only ever filled with whole `&str` pieces
    /// or their ASCII-lowercased copies.
    Inline {
        len: u8,
        buf: [u8; INLINE_CAP],
    },
    Heap(Box<str>),
}

impl DnsName {
    pub const fn new() -> Self {
        Self(Repr::Inline {
            len: 0,
            buf: [0; INLINE_CAP],
        })
    }

    pub fn as_str(&self) -> &str {
        match &self.0 {
            // SAFETY: see the invariant on `Repr::Inline`.
            Repr::Inline { len, buf } => unsafe {
                std::str::from_utf8_unchecked(&buf[..*len as usize])
            },
            Repr::Heap(s) => s,
        }
    }

    pub fn push_str(&mut self, s: &str) {
        self.push_bytes(s, false);
    }

    /// Append `s` with ASCII letters lowercased (non-ASCII text is kept as is).
    pub fn push_str_lowercase(&mut self, s: &str) {
        self.push_bytes(s, true);
    }

    /// Format `value` (e.g. a parsed wire name) without an intermediate `String`.
    pub fn from_display(value: &impl fmt::Display) -> Self {
        use fmt::Write;
        let mut out = Self::new();
        let _ = write!(out, "{value}");
        out
    }

    fn push_bytes(&mut self, s: &str, lowercase: bool) {
        match &mut self.0 {
            Repr::Inline { len, buf } => {
                let start = *len as usize;
                let end = start + s.len();
                if end <= INLINE_CAP {
                    buf[start..end].copy_from_slice(s.as_bytes());
                    if lowercase {
                        buf[start..end].make_ascii_lowercase();
                    }
                    *len = end as u8;
                    return;
                }
                let mut spilled = String::with_capacity(end);
                spilled.push_str(self.as_str());
                push_string(&mut spilled, s, lowercase);
                self.0 = Repr::Heap(spilled.into_boxed_str());
            }
            Repr::Heap(existing) => {
                let mut grown = String::with_capacity(existing.len() + s.len());
                grown.push_str(existing);
                push_string(&mut grown, s, lowercase);
                *existing = grown.into_boxed_str();
            }
        }
    }
}

fn push_string(out: &mut String, s: &str, lowercase: bool) {
    if lowercase {
        out.extend(s.chars().map(|c| c.to_ascii_lowercase()));
    } else {
        out.push_str(s);
    }
}

impl Default for DnsName {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Write for DnsName {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.push_str(s);
        Ok(())
    }
}

impl Deref for DnsName {
    type Target = str;
    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<str> for DnsName {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Borrow<str> for DnsName {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl From<&str> for DnsName {
    fn from(s: &str) -> Self {
        let mut out = Self::new();
        out.push_str(s);
        out
    }
}

impl From<String> for DnsName {
    fn from(s: String) -> Self {
        if s.len() <= INLINE_CAP {
            Self::from(s.as_str())
        } else {
            Self(Repr::Heap(s.into_boxed_str()))
        }
    }
}

impl From<&String> for DnsName {
    fn from(s: &String) -> Self {
        Self::from(s.as_str())
    }
}

impl From<DnsName> for String {
    fn from(n: DnsName) -> Self {
        n.as_str().to_string()
    }
}

impl PartialEq for DnsName {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for DnsName {}

impl PartialEq<str> for DnsName {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for DnsName {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl PartialEq<String> for DnsName {
    fn eq(&self, other: &String) -> bool {
        self.as_str() == other.as_str()
    }
}

impl PartialOrd for DnsName {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for DnsName {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl Hash for DnsName {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

impl fmt::Debug for DnsName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl fmt::Display for DnsName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_names_stay_inline() {
        let n = DnsName::from("www.example.com.");
        assert!(matches!(n.0, Repr::Inline { .. }));
        assert_eq!(n, "www.example.com.");
    }

    #[test]
    fn long_names_spill_to_heap_intact() {
        let long = format!("{}.example.", "a".repeat(80));
        let mut built = DnsName::new();
        built.push_str(&long[..40]);
        built.push_str(&long[40..]);
        assert!(matches!(built.0, Repr::Heap(_)));
        assert_eq!(built, long.as_str());
        assert_eq!(DnsName::from(long.clone()), built);
    }

    #[test]
    fn lowercase_push_only_touches_ascii() {
        let mut n = DnsName::new();
        n.push_str_lowercase("WWW.Ünï.COM");
        assert_eq!(n, "www.Ünï.com");
        let mut spill = DnsName::from("x".repeat(60).as_str());
        spill.push_str_lowercase(".ABC.Ü");
        assert_eq!(spill.as_str(), format!("{}.abc.Ü", "x".repeat(60)));
    }

    #[test]
    fn hashes_like_str_for_borrowed_lookups() {
        let mut m = std::collections::HashMap::new();
        m.insert(DnsName::from("a.example."), 1);
        assert_eq!(m.get("a.example."), Some(&1));
    }

    #[test]
    fn from_display_writes_without_intermediate_string() {
        let n = DnsName::from_display(&format_args!("{}.{}.", "host", "example"));
        assert_eq!(n, "host.example.");
    }

    #[test]
    fn stays_small() {
        assert!(std::mem::size_of::<DnsName>() <= 64);
    }
}
