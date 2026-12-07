use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use dns_enrichment_cache::MmdbProfile;
use maxminddb::Reader;

use super::drivers::{DriverCapabilities, EnrichMmdbDriver, detect_driver, driver_for};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MmdbKind {
    Asn,
    Geo,
}

impl MmdbKind {
    pub const fn static_name(self) -> &'static str {
        match self {
            Self::Asn => "asn",
            Self::Geo => "geo",
        }
    }

    pub const fn name(self) -> &'static str {
        self.static_name()
    }
}

struct LoadedMmdb {
    reader: Reader<Vec<u8>>,
    profile: MmdbProfile,
    mtime: SystemTime,
    driver: Arc<dyn EnrichMmdbDriver>,
    capabilities: DriverCapabilities,
}

pub struct ReloadableMmdb {
    slot_kind: MmdbKind,
    path: PathBuf,
    driver_override: Option<String>,
    loaded: Mutex<Option<LoadedMmdb>>,
    missing_logged: Mutex<bool>,
}

impl ReloadableMmdb {
    pub fn new(kind: MmdbKind, path: PathBuf, driver_override: Option<String>) -> Self {
        Self {
            slot_kind: kind,
            path,
            driver_override,
            loaded: Mutex::new(None),
            missing_logged: Mutex::new(false),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn is_available(&self) -> bool {
        self.path.exists()
    }

    pub fn capabilities(&self) -> DriverCapabilities {
        self.with_reader(|l| l.capabilities)
            .unwrap_or(DriverCapabilities {
                asn: false,
                country: false,
                city: false,
            })
    }

    pub fn describe(&self) -> Option<String> {
        self.with_reader(|l| {
            format!(
                "enrichment {}: {} ({}) at {}",
                self.slot_kind.name(),
                l.driver.driver_label(),
                capability_text(l.capabilities),
                self.path.display()
            )
        })
        .ok()
    }

    pub fn missing_notice(&self) -> Option<String> {
        if !self.path.exists() {
            return Some(format!(
                "enrichment {} database not found at {}",
                self.slot_kind.name(),
                self.path.display()
            ));
        }
        None
    }

    pub fn mark_missing_logged(&self) -> bool {
        let mut g = self.missing_logged.lock().expect("lock");
        if *g {
            return false;
        }
        *g = true;
        true
    }

    pub fn profile(&self) -> Option<MmdbProfile> {
        self.with_reader(|loaded| loaded.profile.clone()).ok()
    }

    pub fn lookup_asn(&self, ip_bytes: &[u8]) -> Option<dns_enrichment_cache::AsnSnapshot> {
        let ip = super::maps::ip_from_bytes(ip_bytes)?;
        self.with_reader(|loaded| {
            if !loaded.capabilities.asn {
                return None;
            }
            loaded.driver.lookup_asn(&loaded.reader, ip)
        })
        .ok()
        .flatten()
    }

    pub fn lookup_geo(&self, ip_bytes: &[u8]) -> Option<dns_enrichment_cache::GeoSnapshot> {
        let ip = super::maps::ip_from_bytes(ip_bytes)?;
        self.with_reader(|loaded| {
            if !loaded.capabilities.country {
                return None;
            }
            loaded.driver.lookup_geo(&loaded.reader, ip)
        })
        .ok()
        .flatten()
    }

    pub fn reload_if_changed(&self) -> Result<Option<String>, io::Error> {
        if !self.path.exists() {
            let mut g = self.loaded.lock().expect("lock");
            *g = None;
            return Ok(None);
        }
        let meta = std::fs::metadata(&self.path)?;
        let mtime = meta.modified()?;
        let needs_reload = {
            let g = self.loaded.lock().expect("lock");
            g.as_ref().is_none_or(|l| l.mtime != mtime)
        };
        if !needs_reload {
            return Ok(None);
        }
        let reader =
            Reader::open_readfile(&self.path).map_err(|e| io::Error::other(e.to_string()))?;
        let database_type = reader.metadata().database_type.clone();
        let build_epoch = reader.metadata().build_epoch;
        let role_asn = self.slot_kind == MmdbKind::Asn;
        let driver_kind = detect_driver(&database_type, role_asn, self.driver_override.as_deref());
        let driver = driver_for(driver_kind);
        let capabilities = driver.capabilities();
        let profile = MmdbProfile {
            kind: format!("{}:{}", self.slot_kind.name(), driver_kind.label()),
            build_epoch,
        };
        let reloaded = {
            let g = self.loaded.lock().expect("lock");
            g.is_some()
        };
        let notice = reloaded.then(|| {
            format!(
                "reloaded {} database ({}) from {}",
                self.slot_kind.name(),
                driver_kind.label(),
                self.path.display()
            )
        });
        let mut g = self.loaded.lock().expect("lock");
        *g = Some(LoadedMmdb {
            reader,
            profile,
            mtime,
            driver,
            capabilities,
        });
        Ok(notice)
    }

    fn with_reader<R, F: FnOnce(&LoadedMmdb) -> R>(&self, f: F) -> Result<R, io::Error> {
        self.reload_if_changed()?;
        if !self.path.exists() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("missing {}", self.path.display()),
            ));
        }
        let g = self.loaded.lock().expect("lock");
        let Some(loaded) = g.as_ref() else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{} database not loaded", self.slot_kind.name()),
            ));
        };
        Ok(f(loaded))
    }
}

fn capability_text(c: DriverCapabilities) -> String {
    let mut parts = Vec::new();
    if c.asn {
        parts.push("asn");
    }
    if c.country {
        parts.push("country");
    }
    if c.city {
        parts.push("city");
    }
    if parts.is_empty() {
        "(none)".into()
    } else {
        parts.join("+")
    }
}
