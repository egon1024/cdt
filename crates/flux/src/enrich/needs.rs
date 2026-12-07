/// Which enrichment dimensions are active for this session (views or filters).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EnrichmentNeeds {
    pub client_asn: bool,
    pub server_asn: bool,
    pub client_country: bool,
    pub server_country: bool,
    pub client_city: bool,
    pub server_city: bool,
}

impl EnrichmentNeeds {
    pub fn needs_asn_db(&self) -> bool {
        self.client_asn || self.server_asn
    }

    pub fn needs_geo_db(&self) -> bool {
        self.client_country || self.server_country || self.client_city || self.server_city
    }

    pub fn needs_city_data(&self) -> bool {
        self.client_city || self.server_city
    }
}

/// MMDB lookup attempts that returned no value (per dimension), for counted messages only.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EnrichmentMissCounts {
    pub client_asn: u64,
    pub server_asn: u64,
    pub client_country: u64,
    pub server_country: u64,
    pub client_city: u64,
    pub server_city: u64,
}

impl EnrichmentMissCounts {
    pub fn merge_add(&mut self, other: &Self) {
        self.client_asn += other.client_asn;
        self.server_asn += other.server_asn;
        self.client_country += other.client_country;
        self.server_country += other.server_country;
        self.client_city += other.client_city;
        self.server_city += other.server_city;
    }

    pub fn merge_sub(&mut self, other: &Self) {
        self.client_asn = self.client_asn.saturating_sub(other.client_asn);
        self.server_asn = self.server_asn.saturating_sub(other.server_asn);
        self.client_country = self.client_country.saturating_sub(other.client_country);
        self.server_country = self.server_country.saturating_sub(other.server_country);
        self.client_city = self.client_city.saturating_sub(other.client_city);
        self.server_city = self.server_city.saturating_sub(other.server_city);
    }

    /// Compact summary for status lines; omits zero counters.
    pub fn format_summary(&self) -> Option<String> {
        let mut parts = Vec::new();
        if self.client_asn > 0 {
            parts.push(format!("client-asn={}", self.client_asn));
        }
        if self.server_asn > 0 {
            parts.push(format!("server-asn={}", self.server_asn));
        }
        if self.client_country > 0 {
            parts.push(format!("client-country={}", self.client_country));
        }
        if self.server_country > 0 {
            parts.push(format!("server-country={}", self.server_country));
        }
        if self.client_city > 0 {
            parts.push(format!("client-city={}", self.client_city));
        }
        if self.server_city > 0 {
            parts.push(format!("server-city={}", self.server_city));
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(" "))
        }
    }
}
