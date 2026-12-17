use serde::{Deserialize, Serialize};

/// Cached ASN lookup for an IP address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsnSnapshot {
    pub asn: u32,
    pub organization: String,
}

/// Cached geo lookup for an IP address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoSnapshot {
    pub country: Option<String>,
    pub city: Option<String>,
}

/// Identity of an MMDB file (driver + slot + build epoch from metadata).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MmdbProfile {
    pub kind: String,
    pub build_epoch: u64,
}

impl MmdbProfile {
    pub fn profile_hash(&self) -> String {
        format!("{}:{}", self.kind, self.build_epoch)
    }
}
