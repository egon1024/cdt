use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use ipnet::{Ipv4Net, Ipv6Net};

pub const UNMATCHED_GROUP_LABEL: &str = "(unmatched)";

#[derive(Debug, Clone)]
pub struct CidrMap {
    pub name: String,
    v4: Vec<(Ipv4Net, String)>,
    v6: Vec<(Ipv6Net, String)>,
}

impl CidrMap {
    pub fn load(name: impl Into<String>, path: &Path) -> Result<Self, String> {
        let content = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for (line_no, line) in content.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split_whitespace();
            let Some(prefix) = parts.next() else {
                continue;
            };
            let label = parts
                .next()
                .ok_or_else(|| {
                    format!(
                        "{}:{}: expected \"prefix label\"",
                        path.display(),
                        line_no + 1
                    )
                })?
                .to_string();
            if let Ok(net) = prefix.parse::<Ipv4Net>() {
                v4.push((net, label));
            } else if let Ok(net) = prefix.parse::<Ipv6Net>() {
                v6.push((net, label));
            } else {
                return Err(format!(
                    "{}:{}: invalid prefix \"{prefix}\"",
                    path.display(),
                    line_no + 1
                ));
            }
        }
        v4.sort_by_key(|a| std::cmp::Reverse(a.0.prefix_len()));
        v6.sort_by_key(|a| std::cmp::Reverse(a.0.prefix_len()));
        Ok(Self {
            name: name.into(),
            v4,
            v6,
        })
    }

    pub fn label_for(&self, ip: IpAddr) -> &str {
        match ip {
            IpAddr::V4(v4) => longest_v4_label(&self.v4, v4),
            IpAddr::V6(v6) => longest_v6_label(&self.v6, v6),
        }
    }
}

fn longest_v4_label(nets: &[(Ipv4Net, String)], ip: Ipv4Addr) -> &str {
    let mut best: Option<(&Ipv4Net, &str)> = None;
    for (net, label) in nets {
        if !net.contains(&ip) {
            continue;
        }
        if best
            .map(|(prev, _)| net.prefix_len() > prev.prefix_len())
            .unwrap_or(true)
        {
            best = Some((net, label.as_str()));
        }
    }
    best.map(|(_, label)| label)
        .unwrap_or(UNMATCHED_GROUP_LABEL)
}

fn longest_v6_label(nets: &[(Ipv6Net, String)], ip: Ipv6Addr) -> &str {
    let mut best: Option<(&Ipv6Net, &str)> = None;
    for (net, label) in nets {
        if !net.contains(&ip) {
            continue;
        }
        if best
            .map(|(prev, _)| net.prefix_len() > prev.prefix_len())
            .unwrap_or(true)
        {
            best = Some((net, label.as_str()));
        }
    }
    best.map(|(_, label)| label)
        .unwrap_or(UNMATCHED_GROUP_LABEL)
}

#[derive(Debug, Clone, Default)]
pub struct CsvMap {
    pub name: String,
    entries: HashMap<String, String>,
}

impl CsvMap {
    pub fn load(name: impl Into<String>, path: &Path) -> Result<Self, String> {
        let content = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        let mut entries = HashMap::new();
        for (line_no, line) in content.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, label) = match line.split_once(',') {
                Some((k, v)) => (k.trim().to_string(), v.trim().to_string()),
                None => {
                    return Err(format!(
                        "{}:{}: expected \"key,label\"",
                        path.display(),
                        line_no + 1
                    ));
                }
            };
            if key.is_empty() || label.is_empty() {
                return Err(format!(
                    "{}:{}: empty key or label",
                    path.display(),
                    line_no + 1
                ));
            }
            entries.insert(key, label);
        }
        Ok(Self {
            name: name.into(),
            entries,
        })
    }

    pub fn label_for_key(&self, key: &str) -> Option<&str> {
        self.entries.get(key).map(|s| s.as_str())
    }
}

pub fn ip_from_bytes(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => {
            let a: [u8; 4] = bytes.try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(a)))
        }
        16 => {
            let a: [u8; 16] = bytes.try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(a)))
        }
        _ => None,
    }
}

pub fn format_ip_addr(ip: IpAddr) -> String {
    ip.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_longest_prefix_wins() {
        let map = CidrMap {
            name: "t".into(),
            v4: vec![
                ("10.0.0.0/8".parse().unwrap(), "office".into()),
                ("10.1.2.0/24".parse().unwrap(), "lab".into()),
            ],
            v6: Vec::new(),
        };
        assert_eq!(map.label_for("10.1.2.3".parse().unwrap()), "lab");
        assert_eq!(map.label_for("10.9.9.9".parse().unwrap()), "office");
        assert_eq!(
            map.label_for("192.0.2.1".parse().unwrap()),
            UNMATCHED_GROUP_LABEL
        );
    }
}
