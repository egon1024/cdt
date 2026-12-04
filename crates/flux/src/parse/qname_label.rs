//! QName grouping labels (naive suffix stack vs public-suffix–aware).

use super::name::DnsName;
use super::record::qname_level_label;

/// Multi-label public suffixes (longest match wins). Curated subset; extend as needed.
const MULTI_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk", "net.uk", "sch.uk", "com.au",
    "net.au", "org.au", "edu.au", "gov.au", "co.nz", "org.nz", "co.jp", "ne.jp", "or.jp", "co.kr",
    "com.br", "com.mx", "com.ar", "co.za", "com.cn",
];

fn labels_of(name: &str) -> Vec<String> {
    name.trim_end_matches('.')
        .split('.')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect()
}

fn suffix_label_len(labels: &[String]) -> usize {
    let mut best = 1usize;
    for rule in MULTI_SUFFIXES {
        let parts: Vec<_> = rule.split('.').collect();
        if labels.len() >= parts.len()
            && labels[labels.len() - parts.len()..]
                .iter()
                .zip(parts.iter())
                .all(|(a, b)| a == b)
        {
            best = best.max(parts.len());
        }
    }
    // single-label TLD is always at least 1
    best.max(1)
}

/// Index in `labels` where registrable domain (eTLD+1) starts.
fn registrable_start(labels: &[String]) -> usize {
    if labels.is_empty() {
        return 0;
    }
    let suf = suffix_label_len(labels);
    if labels.len() <= suf {
        return 0;
    }
    labels.len().saturating_sub(suf + 1)
}

/// Grouping label for qname views at `level` (1–9). Smart mode uses public suffix rules.
pub fn qname_group_label(name: &str, level: u8, smart: bool) -> String {
    if level == 0 || name.is_empty() {
        return name.to_string();
    }
    if !smart {
        return qname_level_label(name, level);
    }
    let labels = labels_of(name);
    if labels.is_empty() {
        return name.to_string();
    }
    let suf_len = suffix_label_len(&labels);
    let reg_idx = registrable_start(&labels);
    let level = level.max(1) as usize;
    let start = match level {
        1 => labels.len().saturating_sub(suf_len),
        2 => reg_idx,
        n => reg_idx.saturating_sub(n - 2),
    };
    labels[start..].join(".")
}

/// Names with more labels than this take the allocating path (wire names allow at most 127).
const MAX_LABELS: usize = 128;

/// Allocation-free equivalent of [`qname_group_label`], used for per-message view keys.
pub fn qname_group_key(name: &str, level: u8, smart: bool) -> DnsName {
    if level == 0 || name.is_empty() {
        return DnsName::from(name);
    }
    if !smart {
        return DnsName::from(naive_level_suffix(name, level));
    }
    let trimmed = name.trim_end_matches('.');
    let mut spans = [(0usize, 0usize); MAX_LABELS];
    let mut n = 0usize;
    let mut start = 0usize;
    for (i, b) in trimmed
        .bytes()
        .enumerate()
        .chain(std::iter::once((trimmed.len(), b'.')))
    {
        if b != b'.' {
            continue;
        }
        if i > start {
            if n == MAX_LABELS {
                return DnsName::from(qname_group_label(name, level, smart));
            }
            spans[n] = (start, i);
            n += 1;
        }
        start = i + 1;
    }
    if n == 0 {
        return DnsName::from(name);
    }
    let label = |k: usize| &trimmed[spans[k].0..spans[k].1];

    let mut suf_len = 1usize;
    for rule in MULTI_SUFFIXES {
        let parts = rule.split('.').count();
        if n >= parts
            && rule
                .split('.')
                .enumerate()
                .all(|(j, part)| label(n - parts + j).eq_ignore_ascii_case(part))
        {
            suf_len = suf_len.max(parts);
        }
    }
    let reg_idx = if n <= suf_len { 0 } else { n - suf_len - 1 };
    let first = match level {
        1 => n.saturating_sub(suf_len),
        2 => reg_idx,
        k => reg_idx.saturating_sub(k as usize - 2),
    };
    let mut out = DnsName::new();
    for k in first..n {
        if k > first {
            out.push_str(".");
        }
        out.push_str_lowercase(label(k));
    }
    out
}

/// Borrowed form of [`qname_level_label`]: the last `level` labels of `name`.
fn naive_level_suffix(name: &str, level: u8) -> &str {
    let trimmed = name.trim_end_matches('.');
    let mut pos = trimmed.len();
    for _ in 0..level {
        match trimmed[..pos].rfind('.') {
            Some(dot) => pos = dot,
            None => return trimmed,
        }
    }
    &trimmed[pos + 1..]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_key_matches_group_label() {
        let long = format!("{}example.com.", "a.".repeat(140));
        let names = [
            "",
            ".",
            "..",
            "com",
            "com.",
            "a.b.example.com.",
            "WWW.Foo.Example.CO.UK.",
            "www.foo.example.co.uk",
            "co.uk.",
            "x.co.uk",
            "a..b.example.com.",
            "a.com..",
            ".leading.example.",
            "Ünï.Example.COM.",
            "host1234.bulk.example.",
            long.as_str(),
        ];
        for name in names {
            for level in 0..=10u8 {
                for smart in [false, true] {
                    assert_eq!(
                        qname_group_key(name, level, smart),
                        qname_group_label(name, level, smart),
                        "name={name:?} level={level} smart={smart}"
                    );
                }
            }
        }
    }

    #[test]
    fn naive_unchanged() {
        assert_eq!(
            qname_group_label("a.b.example.com.", 2, false),
            "example.com"
        );
    }

    #[test]
    fn smart_co_uk_level_2() {
        assert_eq!(
            qname_group_label("www.foo.example.co.uk.", 2, true),
            "example.co.uk"
        );
    }

    #[test]
    fn smart_com_level_2() {
        assert_eq!(
            qname_group_label("www.foo.example.com.", 2, true),
            "example.com"
        );
    }
}
