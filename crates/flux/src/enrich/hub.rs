use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use dns_enrichment_cache::{AsnSnapshot, GeoSnapshot, SqliteEnrichmentCache, now_unix};
use lru::LruCache;
use std::num::NonZeroUsize;

use super::cache_writer::{CacheWriteOp, CacheWriterHandle};
use super::classifier::{
    AddressSide, AsnClassifier, CityClassifier, Classifier, ClientGroupClassifier,
    CountryClassifier,
};
use super::maps::{CidrMap, CsvMap, UNMATCHED_GROUP_LABEL, ip_from_bytes};
use super::mmdb::{MmdbKind, ReloadableMmdb};

const THREAD_LRU_CAPACITY: usize = 4096;

#[derive(Debug, thiserror::Error)]
#[error("enrichment unavailable")]
pub struct EnrichLookupError;

pub struct EnrichHub {
    asn_db: Option<ReloadableMmdb>,
    geo_db: Option<ReloadableMmdb>,
    cidr_maps: HashMap<String, Arc<CidrMap>>,
    csv_maps: HashMap<String, Arc<CsvMap>>,
    shared_cache: Option<Arc<SqliteEnrichmentCache>>,
    cache_writes: bool,
    cache_writer: CacheWriterHandle,
    miss_default: Option<String>,
}

impl EnrichHub {
    pub fn build(
        asn_db: Option<PathBuf>,
        geo_db: Option<PathBuf>,
        cidr_maps: Vec<(String, PathBuf)>,
        csv_maps: Vec<(String, PathBuf)>,
        enrich_cache: bool,
        mmdb_driver: Option<String>,
        miss_default: Option<String>,
    ) -> Result<Arc<Self>, String> {
        let driver_override = mmdb_driver.clone();
        let asn_reader =
            asn_db.map(|p| ReloadableMmdb::new(MmdbKind::Asn, p, driver_override.clone()));
        let geo_reader = geo_db.map(|p| ReloadableMmdb::new(MmdbKind::Geo, p, mmdb_driver));
        let shared_cache = if enrich_cache {
            Some(
                SqliteEnrichmentCache::open(&dns_enrichment_cache::default_enrichment_db_path())
                    .map_err(|e| e.to_string())?,
            )
        } else {
            None
        };
        let cache_writer = if enrich_cache {
            CacheWriterHandle::spawn(None, 64).map_err(|e| e.to_string())?
        } else {
            CacheWriterHandle::disabled()
        };
        let mut cidr = HashMap::new();
        for (name, path) in cidr_maps {
            let map = Arc::new(CidrMap::load(name.clone(), &path)?);
            cidr.insert(name, map);
        }
        let mut csv = HashMap::new();
        for (name, path) in csv_maps {
            let map = Arc::new(CsvMap::load(name.clone(), &path)?);
            csv.insert(name, map);
        }
        Ok(Arc::new(Self {
            asn_db: asn_reader,
            geo_db: geo_reader,
            cidr_maps: cidr,
            csv_maps: csv,
            shared_cache: shared_cache.map(Arc::new),
            cache_writes: enrich_cache,
            cache_writer,
            miss_default,
        }))
    }

    pub fn cidr_map(&self, name: &str) -> Option<&Arc<CidrMap>> {
        self.cidr_maps.get(name)
    }

    pub fn cidr_map_names(&self) -> impl Iterator<Item = &str> {
        self.cidr_maps.keys().map(String::as_str)
    }

    pub fn classify_client_asn(&self, record: &crate::parse::ObservationRecord) -> Option<String> {
        AsnClassifier {
            side: AddressSide::Client,
        }
        .classify(record, self)
    }

    pub fn classify_server_asn(&self, record: &crate::parse::ObservationRecord) -> Option<String> {
        AsnClassifier {
            side: AddressSide::Server,
        }
        .classify(record, self)
    }

    pub fn classify_client_country(
        &self,
        record: &crate::parse::ObservationRecord,
    ) -> Option<String> {
        CountryClassifier {
            side: AddressSide::Client,
        }
        .classify(record, self)
    }

    pub fn classify_server_country(
        &self,
        record: &crate::parse::ObservationRecord,
    ) -> Option<String> {
        CountryClassifier {
            side: AddressSide::Server,
        }
        .classify(record, self)
    }

    pub fn classify_client_city(&self, record: &crate::parse::ObservationRecord) -> Option<String> {
        CityClassifier {
            side: AddressSide::Client,
        }
        .classify(record, self)
    }

    pub fn classify_server_city(&self, record: &crate::parse::ObservationRecord) -> Option<String> {
        CityClassifier {
            side: AddressSide::Server,
        }
        .classify(record, self)
    }

    pub fn classify_client_group(
        &self,
        map_name: &str,
        record: &crate::parse::ObservationRecord,
    ) -> String {
        ClientGroupClassifier {
            map_name: map_name.to_string(),
        }
        .classify(record, self)
        .unwrap_or_else(|| UNMATCHED_GROUP_LABEL.into())
    }

    pub fn asn_label(&self, ip_bytes: &[u8]) -> Option<String> {
        self.lookup_asn(ip_bytes).map(|snap| format_asn(&snap))
    }

    pub fn country_label(&self, ip_bytes: &[u8]) -> Option<String> {
        self.lookup_geo(ip_bytes)
            .and_then(|g| g.country.map(|c| c.to_ascii_uppercase()))
    }

    pub fn city_label(&self, ip_bytes: &[u8]) -> Option<String> {
        self.lookup_geo(ip_bytes).and_then(|g| g.city)
    }

    /// Returns `(label, raw_miss)`. `raw_miss` is true when the database was queried and returned
    /// no value; applies `miss_default` to `label` when configured.
    pub fn resolve_asn_label(&self, ip_bytes: &[u8]) -> (Option<String>, bool) {
        let Some(db) = &self.asn_db else {
            return (None, false);
        };
        if !db.is_available() {
            return (None, false);
        }
        match self.asn_label(ip_bytes) {
            Some(v) => (Some(v), false),
            None => (self.miss_default.clone(), true),
        }
    }

    pub fn resolve_country_label(&self, ip_bytes: &[u8]) -> (Option<String>, bool) {
        let Some(db) = &self.geo_db else {
            return (None, false);
        };
        if !db.is_available() || !db.capabilities().country {
            return (None, false);
        }
        match self.country_label(ip_bytes) {
            Some(v) => (Some(v), false),
            None => (self.miss_default.clone(), true),
        }
    }

    pub fn resolve_city_label(&self, ip_bytes: &[u8]) -> (Option<String>, bool) {
        let Some(db) = &self.geo_db else {
            return (None, false);
        };
        if !db.is_available() || !db.capabilities().city {
            return (None, false);
        }
        match self.city_label(ip_bytes) {
            Some(v) => (Some(v), false),
            None => (self.miss_default.clone(), true),
        }
    }

    pub fn client_group_label(&self, map_name: &str, ip_bytes: &[u8]) -> String {
        let Some(ip) = ip_from_bytes(ip_bytes) else {
            return UNMATCHED_GROUP_LABEL.into();
        };
        if let Some(map) = self.cidr_maps.get(map_name) {
            return map.label_for(ip).to_string();
        }
        if let Some(map) = self.csv_maps.get(map_name) {
            let key = super::maps::format_ip_addr(ip);
            return map
                .label_for_key(&key)
                .unwrap_or(UNMATCHED_GROUP_LABEL)
                .to_string();
        }
        UNMATCHED_GROUP_LABEL.into()
    }

    pub fn lookup_asn(&self, ip_bytes: &[u8]) -> Option<AsnSnapshot> {
        let ip = ip_from_bytes(ip_bytes)?;
        with_thread_lru(|lru| {
            if let Some(snap) = lru.asn.get(&ip).cloned() {
                return Some(snap);
            }
            let snap = self.load_asn(ip, ip_bytes)?;
            lru.asn.put(ip, snap.clone());
            Some(snap)
        })
    }

    pub fn lookup_geo(&self, ip_bytes: &[u8]) -> Option<GeoSnapshot> {
        let ip = ip_from_bytes(ip_bytes)?;
        with_thread_lru(|lru| {
            if let Some(snap) = lru.geo.get(&ip).cloned() {
                return Some(snap);
            }
            let snap = self.load_geo(ip, ip_bytes)?;
            lru.geo.put(ip, snap.clone());
            Some(snap)
        })
    }

    fn load_asn(&self, ip: IpAddr, ip_bytes: &[u8]) -> Option<AsnSnapshot> {
        let reader = self.asn_db.as_ref()?;
        if let Some(cache) = &self.shared_cache {
            if let Some(profile) = reader.profile() {
                if let Some(snap) = cache.get_asn(ip, &profile, now_unix()) {
                    return Some(snap);
                }
            }
        }
        let snap = reader.lookup_asn(ip_bytes)?;
        if self.cache_writes {
            if let Some(profile) = reader.profile() {
                if self.shared_cache.is_some() {
                    self.cache_writer.queue(CacheWriteOp::Asn {
                        ip,
                        profile,
                        snapshot: snap.clone(),
                    });
                }
            }
        }
        Some(snap)
    }

    fn load_geo(&self, ip: IpAddr, ip_bytes: &[u8]) -> Option<GeoSnapshot> {
        let reader = self.geo_db.as_ref()?;
        if let Some(cache) = &self.shared_cache {
            if let Some(profile) = reader.profile() {
                if let Some(snap) = cache.get_geo(ip, &profile, now_unix()) {
                    return Some(snap);
                }
            }
        }
        let snap = reader.lookup_geo(ip_bytes)?;
        if self.cache_writes {
            if let Some(profile) = reader.profile() {
                if self.shared_cache.is_some() {
                    self.cache_writer.queue(CacheWriteOp::Geo {
                        ip,
                        profile,
                        snapshot: snap.clone(),
                    });
                }
            }
        }
        Some(snap)
    }

    pub fn poll_reload_notices(&self) -> Vec<String> {
        use std::collections::HashMap;
        use std::path::PathBuf;

        let mut by_path: HashMap<PathBuf, (String, Vec<MmdbKind>)> = HashMap::new();
        for (kind, slot) in [(MmdbKind::Asn, &self.asn_db), (MmdbKind::Geo, &self.geo_db)] {
            let Some(db) = slot else {
                continue;
            };
            let Ok(Some(msg)) = db.reload_if_changed() else {
                continue;
            };
            let path = db.path().to_path_buf();
            let entry = by_path.entry(path).or_insert((msg, Vec::new()));
            entry.1.push(kind);
        }
        by_path
            .into_iter()
            .map(|(path, (msg, kinds))| {
                if kinds.len() > 1 {
                    let slots: Vec<_> = kinds.iter().map(|k| k.name()).collect();
                    format!(
                        "reloaded database ({}) from {}",
                        slots.join("+"),
                        path.display()
                    )
                } else {
                    msg
                }
            })
            .collect()
    }

    pub fn collect_startup_notices(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(db) = &self.asn_db {
            if db.is_available() {
                if let Some(line) = db.describe() {
                    out.push(line);
                }
            }
        }
        if let Some(db) = &self.geo_db {
            if db.is_available() {
                let duplicate = self.asn_db.as_ref().is_some_and(|a| a.path() == db.path());
                if !duplicate {
                    if let Some(line) = db.describe() {
                        out.push(line);
                    }
                }
            }
        }
        out
    }

    pub fn collect_capability_notices(&self, needs_city: bool) -> Vec<String> {
        if !needs_city {
            return Vec::new();
        }
        let caps = self
            .geo_db
            .as_ref()
            .map(|db| db.capabilities())
            .or_else(|| self.asn_db.as_ref().map(|db| db.capabilities()));
        let Some(caps) = caps else {
            return Vec::new();
        };
        if caps.city {
            return Vec::new();
        }
        vec!["enrichment city views require a database with city data (e.g. MaxMind GeoIP2 City); the configured MMDB provides asn/country only".into()]
    }

    pub fn collect_missing_db_notices(&self, needs_asn: bool, needs_geo: bool) -> Vec<String> {
        let mut out = Vec::new();
        if needs_asn {
            if let Some(db) = &self.asn_db {
                if !db.is_available() {
                    let msg = db.missing_notice().unwrap_or_else(|| {
                        format!(
                            "enrichment asn database not found at {}",
                            db.path().display()
                        )
                    });
                    if db.mark_missing_logged() {
                        out.push(msg);
                    }
                }
            } else if needs_asn {
                out.push(
                    "enrichment asn database not configured; set +asn-db=PATH or enrichment.asn_db in $XDG_CONFIG_HOME/cdt/flux.yaml"
                        .into(),
                );
            }
        }
        if needs_geo {
            if let Some(db) = &self.geo_db {
                if !db.is_available() {
                    let msg = db.missing_notice().unwrap_or_else(|| {
                        format!(
                            "enrichment geo database not found at {}",
                            db.path().display()
                        )
                    });
                    if db.mark_missing_logged() {
                        out.push(msg);
                    }
                }
            } else if needs_geo {
                out.push(
                    "enrichment geo database not configured; set +geo-db=PATH or enrichment.geo_db in $XDG_CONFIG_HOME/cdt/flux.yaml"
                        .into(),
                );
            }
        }
        out
    }

    pub fn shutdown(self: Arc<Self>) {
        self.cache_writer.shutdown();
    }
}

fn format_asn(snap: &AsnSnapshot) -> String {
    if snap.organization.is_empty() {
        format!("AS{}", snap.asn)
    } else {
        format!("AS{} {}", snap.asn, snap.organization)
    }
}

struct ThreadLru {
    asn: LruCache<IpAddr, AsnSnapshot>,
    geo: LruCache<IpAddr, GeoSnapshot>,
}

thread_local! {
    static THREAD_LRU: std::cell::RefCell<Option<ThreadLru>> = const { std::cell::RefCell::new(None) };
}

fn with_thread_lru<R, F: FnOnce(&mut ThreadLru) -> R>(f: F) -> R {
    THREAD_LRU.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            let cap = NonZeroUsize::new(THREAD_LRU_CAPACITY).unwrap();
            *slot = Some(ThreadLru {
                asn: LruCache::new(cap),
                geo: LruCache::new(cap),
            });
        }
        f(slot.as_mut().unwrap())
    })
}
