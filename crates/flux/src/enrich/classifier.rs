use crate::parse::ObservationRecord;

use super::hub::EnrichHub;

/// Derives a string dimension from a counted observation (ASN, country, group, …).
pub trait Classifier: Send + Sync {
    fn classify(&self, record: &ObservationRecord, hub: &EnrichHub) -> Option<String>;
}

#[derive(Debug, Clone, Copy)]
pub enum AddressSide {
    Client,
    Server,
}

#[derive(Debug, Clone, Copy)]
pub struct AsnClassifier {
    pub side: AddressSide,
}

impl Classifier for AsnClassifier {
    fn classify(&self, record: &ObservationRecord, hub: &EnrichHub) -> Option<String> {
        let ip = match self.side {
            AddressSide::Client => record.initiator_ip(),
            AddressSide::Server => record.responder_ip(),
        };
        hub.resolve_asn_label(ip).0
    }
}

#[derive(Debug, Clone, Copy)]
pub struct CountryClassifier {
    pub side: AddressSide,
}

impl Classifier for CountryClassifier {
    fn classify(&self, record: &ObservationRecord, hub: &EnrichHub) -> Option<String> {
        let ip = match self.side {
            AddressSide::Client => record.initiator_ip(),
            AddressSide::Server => record.responder_ip(),
        };
        hub.resolve_country_label(ip).0
    }
}

#[derive(Debug, Clone, Copy)]
pub struct CityClassifier {
    pub side: AddressSide,
}

impl Classifier for CityClassifier {
    fn classify(&self, record: &ObservationRecord, hub: &EnrichHub) -> Option<String> {
        let ip = match self.side {
            AddressSide::Client => record.initiator_ip(),
            AddressSide::Server => record.responder_ip(),
        };
        hub.resolve_city_label(ip).0
    }
}

#[derive(Debug, Clone)]
pub struct ClientGroupClassifier {
    pub map_name: String,
}

impl Classifier for ClientGroupClassifier {
    fn classify(&self, record: &ObservationRecord, hub: &EnrichHub) -> Option<String> {
        Some(hub.client_group_label(&self.map_name, record.initiator_ip()))
    }
}
