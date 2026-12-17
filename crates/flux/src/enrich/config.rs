use std::path::{Path, PathBuf};

use serde::Deserialize;

#[derive(Debug, Default, Deserialize)]
struct FluxYamlRoot {
    enrichment: Option<EnrichmentYaml>,
}

#[derive(Debug, Default, Deserialize)]
struct EnrichmentYaml {
    asn_db: Option<PathBuf>,
    geo_db: Option<PathBuf>,
    mmdb_driver: Option<String>,
    miss_default: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct EnrichmentConfigDefaults {
    pub asn_db: Option<PathBuf>,
    pub geo_db: Option<PathBuf>,
    pub mmdb_driver: Option<String>,
    pub miss_default: Option<String>,
}

pub fn default_flux_yaml_path() -> Option<PathBuf> {
    if let Some(config) = std::env::var_os("XDG_CONFIG_HOME") {
        return Some(PathBuf::from(config).join("cdt/flux.yaml"));
    }
    directories::BaseDirs::new().map(|d| d.config_dir().join("cdt/flux.yaml"))
}

pub fn load_enrichment_defaults(path: &Path) -> EnrichmentConfigDefaults {
    let Ok(content) = std::fs::read_to_string(path) else {
        return EnrichmentConfigDefaults::default();
    };
    let parsed: FluxYamlRoot = match serde_yaml::from_str(&content) {
        Ok(v) => v,
        Err(_) => return EnrichmentConfigDefaults::default(),
    };
    let enrichment = parsed.enrichment.unwrap_or_default();
    EnrichmentConfigDefaults {
        asn_db: enrichment.asn_db,
        geo_db: enrichment.geo_db,
        mmdb_driver: enrichment.mmdb_driver,
        miss_default: enrichment.miss_default,
    }
}

pub fn merge_enrichment_defaults(
    asn_db: &mut Option<PathBuf>,
    geo_db: &mut Option<PathBuf>,
    mmdb_driver: &mut Option<String>,
    miss_default: &mut Option<String>,
) {
    let Some(path) = default_flux_yaml_path() else {
        return;
    };
    let defaults = load_enrichment_defaults(&path);
    if asn_db.is_none() {
        *asn_db = defaults.asn_db;
    }
    if geo_db.is_none() {
        *geo_db = defaults.geo_db;
    }
    if mmdb_driver.is_none() {
        *mmdb_driver = defaults.mmdb_driver;
    }
    if miss_default.is_none() {
        *miss_default = defaults.miss_default;
    }
}
