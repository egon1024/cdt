use std::net::IpAddr;

use dns_enrichment_cache::{AsnSnapshot, GeoSnapshot};
use maxminddb::Reader;
use maxminddb::geoip2;

use super::{DriverCapabilities, EnrichMmdbDriver};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaxMindRole {
    Asn,
    City,
    Country,
}

pub struct MaxMindDriver {
    role: MaxMindRole,
}

impl MaxMindDriver {
    pub fn new(role: MaxMindRole) -> Self {
        Self { role }
    }

    pub fn capabilities(role: MaxMindRole) -> DriverCapabilities {
        match role {
            MaxMindRole::Asn => DriverCapabilities {
                asn: true,
                country: false,
                city: false,
            },
            MaxMindRole::City | MaxMindRole::Country => DriverCapabilities {
                asn: false,
                country: true,
                city: matches!(role, MaxMindRole::City),
            },
        }
    }
}

impl EnrichMmdbDriver for MaxMindDriver {
    fn capabilities(&self) -> DriverCapabilities {
        Self::capabilities(self.role)
    }

    fn driver_label(&self) -> &'static str {
        match self.role {
            MaxMindRole::Asn => "maxmind-asn",
            MaxMindRole::City => "maxmind-city",
            MaxMindRole::Country => "maxmind-country",
        }
    }

    fn lookup_asn(&self, reader: &Reader<Vec<u8>>, ip: IpAddr) -> Option<AsnSnapshot> {
        if !self.capabilities().asn {
            return None;
        }
        let result = reader.lookup(ip).ok()?;
        let asn: geoip2::Asn = result.decode().ok().flatten()?;
        let number = asn.autonomous_system_number?;
        let organization = asn
            .autonomous_system_organization
            .map(|s| s.to_string())
            .unwrap_or_else(|| "unknown".into());
        Some(AsnSnapshot {
            asn: number,
            organization,
        })
    }

    fn lookup_geo(&self, reader: &Reader<Vec<u8>>, ip: IpAddr) -> Option<GeoSnapshot> {
        if !self.capabilities().country {
            return None;
        }
        let result = reader.lookup(ip).ok()?;
        let city: geoip2::City = result.decode().ok().flatten()?;
        let country = city.country.iso_code.map(|s| s.to_string());
        let city_name = if self.capabilities().city {
            city.city.names.english.map(|s| s.to_string())
        } else {
            None
        };
        Some(GeoSnapshot {
            country,
            city: city_name,
        })
    }
}
