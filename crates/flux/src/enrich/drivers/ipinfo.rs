use std::net::IpAddr;

use dns_enrichment_cache::AsnSnapshot;
use dns_enrichment_cache::GeoSnapshot;
use maxminddb::Reader;
use serde::Deserialize;

use super::{DriverCapabilities, EnrichMmdbDriver};

#[derive(Debug, Deserialize)]
struct IpinfoRecord {
    asn: Option<String>,
    as_name: Option<String>,
    country_code: Option<String>,
    #[allow(dead_code)]
    country: Option<String>,
}

pub struct IpinfoLiteDriver;

impl IpinfoLiteDriver {
    pub fn capabilities() -> DriverCapabilities {
        DriverCapabilities {
            asn: true,
            country: true,
            city: false,
        }
    }

    fn decode_record(reader: &Reader<Vec<u8>>, ip: IpAddr) -> Option<IpinfoRecord> {
        let result = reader.lookup(ip).ok()?;
        result.decode().ok().flatten()
    }

    fn parse_asn_number(raw: &str) -> Option<u32> {
        let digits = raw.strip_prefix("AS").or_else(|| raw.strip_prefix("as"))?;
        digits.parse().ok()
    }
}

impl EnrichMmdbDriver for IpinfoLiteDriver {
    fn capabilities(&self) -> DriverCapabilities {
        Self::capabilities()
    }

    fn driver_label(&self) -> &'static str {
        "ipinfo-lite"
    }

    fn lookup_asn(&self, reader: &Reader<Vec<u8>>, ip: IpAddr) -> Option<AsnSnapshot> {
        let rec = Self::decode_record(reader, ip)?;
        let raw = rec.asn?;
        let asn = Self::parse_asn_number(&raw)?;
        let organization = rec
            .as_name
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".into());
        Some(AsnSnapshot { asn, organization })
    }

    fn lookup_geo(&self, reader: &Reader<Vec<u8>>, ip: IpAddr) -> Option<GeoSnapshot> {
        let rec = Self::decode_record(reader, ip)?;
        let country = rec.country_code.map(|c| c.to_ascii_uppercase());
        Some(GeoSnapshot {
            country,
            city: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_asn_prefix() {
        assert_eq!(IpinfoLiteDriver::parse_asn_number("AS174"), Some(174));
        assert_eq!(IpinfoLiteDriver::parse_asn_number("15169"), None);
    }
}
