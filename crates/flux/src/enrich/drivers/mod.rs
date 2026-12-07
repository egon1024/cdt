mod ipinfo;
mod maxmind;

use std::net::IpAddr;
use std::sync::Arc;

use dns_enrichment_cache::{AsnSnapshot, GeoSnapshot};
use maxminddb::Reader;

pub use ipinfo::IpinfoLiteDriver;
pub use maxmind::{MaxMindDriver, MaxMindRole};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverCapabilities {
    pub asn: bool,
    pub country: bool,
    pub city: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverKind {
    MaxMind(MaxMindRole),
    IpinfoLite,
}

impl DriverKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::MaxMind(MaxMindRole::Asn) => "maxmind-asn",
            Self::MaxMind(MaxMindRole::City) => "maxmind-city",
            Self::MaxMind(MaxMindRole::Country) => "maxmind-country",
            Self::IpinfoLite => "ipinfo-lite",
        }
    }
}

pub trait EnrichMmdbDriver: Send + Sync {
    fn capabilities(&self) -> DriverCapabilities;
    fn driver_label(&self) -> &'static str;
    fn lookup_asn(&self, reader: &Reader<Vec<u8>>, ip: IpAddr) -> Option<AsnSnapshot>;
    fn lookup_geo(&self, reader: &Reader<Vec<u8>>, ip: IpAddr) -> Option<GeoSnapshot>;
}

pub fn detect_driver(
    database_type: &str,
    role_asn: bool,
    override_name: Option<&str>,
) -> DriverKind {
    if let Some(name) = override_name {
        let n = name.to_ascii_lowercase();
        if matches!(n.as_str(), "ipinfo" | "ipinfo-lite" | "ipinfo_lite") {
            return DriverKind::IpinfoLite;
        }
        if matches!(n.as_str(), "maxmind" | "geoip2" | "maxmind-geoip2") {
            return if role_asn {
                DriverKind::MaxMind(MaxMindRole::Asn)
            } else {
                DriverKind::MaxMind(MaxMindRole::City)
            };
        }
    }

    let blob = database_type.to_ascii_lowercase();

    if blob.contains("ipinfo") || blob.contains("bundle_location_lite") {
        return DriverKind::IpinfoLite;
    }

    if blob.contains("asn") {
        return DriverKind::MaxMind(MaxMindRole::Asn);
    }
    if blob.contains("city") {
        return DriverKind::MaxMind(MaxMindRole::City);
    }
    if blob.contains("country") {
        return DriverKind::MaxMind(MaxMindRole::Country);
    }

    if role_asn {
        DriverKind::MaxMind(MaxMindRole::Asn)
    } else {
        DriverKind::MaxMind(MaxMindRole::City)
    }
}

pub fn driver_for(kind: DriverKind) -> Arc<dyn EnrichMmdbDriver> {
    match kind {
        DriverKind::IpinfoLite => Arc::new(IpinfoLiteDriver),
        DriverKind::MaxMind(role) => Arc::new(MaxMindDriver::new(role)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_ipinfo_from_metadata() {
        assert_eq!(
            detect_driver("IPinfo Lite", true, None),
            DriverKind::IpinfoLite
        );
    }

    #[test]
    fn detect_maxmind_asn_from_metadata() {
        assert_eq!(
            detect_driver("GeoLite2-ASN", true, None),
            DriverKind::MaxMind(MaxMindRole::Asn)
        );
    }

    #[test]
    fn override_forces_ipinfo() {
        assert_eq!(
            detect_driver("GeoLite2-City", false, Some("ipinfo-lite")),
            DriverKind::IpinfoLite
        );
    }
}
