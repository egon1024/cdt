use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

use dns_enrichment_cache::MmdbProfile;
use maxminddb::Reader;
use maxminddb::geoip2;

use super::maps::ip_from_bytes;

#[derive(Debug, Clone, Copy)]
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

#[derive(Debug)]
struct LoadedMmdb {
    reader: Reader<Vec<u8>>,
    profile: MmdbProfile,
    mtime: SystemTime,
}

#[derive(Debug)]
pub struct ReloadableMmdb {
    kind: MmdbKind,
    path: PathBuf,
    loaded: Mutex<Option<LoadedMmdb>>,
    missing_logged: Mutex<bool>,
}

impl ReloadableMmdb {
    pub fn new(kind: MmdbKind, path: PathBuf) -> Self {
        Self {
            kind,
            path,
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

    pub fn missing_notice(&self) -> Option<String> {
        if !self.path.exists() {
            return Some(format!(
                "enrichment {} database not found at {}",
                self.kind.name(),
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
        let ip = ip_from_bytes(ip_bytes)?;
        self.with_reader(|loaded| {
            let result = loaded.reader.lookup(ip).ok()?;
            let asn: geoip2::Asn = match result.decode() {
                Ok(Some(v)) => v,
                _ => return None,
            };
            let number = asn.autonomous_system_number?;
            let organization = asn
                .autonomous_system_organization
                .map(|s| s.to_string())
                .unwrap_or_else(|| "unknown".into());
            Some(dns_enrichment_cache::AsnSnapshot {
                asn: number,
                organization,
            })
        })
        .ok()
        .flatten()
    }

    pub fn lookup_geo(&self, ip_bytes: &[u8]) -> Option<dns_enrichment_cache::GeoSnapshot> {
        let ip = ip_from_bytes(ip_bytes)?;
        self.with_reader(|loaded| {
            let result = loaded.reader.lookup(ip).ok()?;
            let city: geoip2::City = match result.decode() {
                Ok(Some(v)) => v,
                _ => return None,
            };
            let country = city.country.iso_code.map(|s| s.to_string());
            let city_name = city
                .city
                .names
                .english
                .map(|s| s.to_string());
            Some(dns_enrichment_cache::GeoSnapshot {
                country,
                city: city_name,
            })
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
        let build_epoch = u64::from(reader.metadata().build_epoch);
        let reloaded = {
            let g = self.loaded.lock().expect("lock");
            g.is_some()
        };
        let profile = MmdbProfile {
            kind: self.kind.name(),
            build_epoch,
        };
        let notice = reloaded.then(|| {
            format!(
                "reloaded {} database from {}",
                self.kind.name(),
                self.path.display()
            )
        });
        let mut g = self.loaded.lock().expect("lock");
        *g = Some(LoadedMmdb {
            reader,
            profile,
            mtime,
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
                format!("{} database not loaded", self.kind.name()),
            ));
        };
        Ok(f(loaded))
    }
}