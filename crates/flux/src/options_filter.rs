use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::filter_field_name_in_plus;
use crate::enrich::{EnrichHub, EnrichmentNeeds};
use crate::filter::{
    CompiledFilter, EndpointIndex, EndpointResolver, EvalContext, Predicate, build_compiled,
    compile_saved_filter, effective_qr, embedded_iana_tlds, load_named_filter, parse_filter_flags,
    predicate_requires_response, preset_by_name,
};
use crate::pipeline::SessionNotices;

use super::{FluxOptions, OptionsError, ViewId};

impl FluxOptions {
    pub fn compile_filter(
        &self,
        _resolver: &dyn EndpointResolver,
    ) -> Result<CompiledFilter, OptionsError> {
        let mut parts =
            parse_filter_flags(&self.filter_tokens).map_err(|e| OptionsError::InvalidValue {
                name: "filter".into(),
                detail: e.to_string(),
            })?;

        if let Some(preset) = &self.preset {
            let (_, pred) = preset_by_name(preset).ok_or_else(|| OptionsError::InvalidValue {
                name: "+preset".into(),
                detail: format!("unknown preset {preset}"),
            })?;
            parts.push(pred);
        }

        if let Some(name) = &self.saved_filter {
            let dirs = self.filter_search_dirs();
            let (_path, content) =
                load_named_filter(name, &dirs).map_err(|e| OptionsError::InvalidValue {
                    name: "+filter".into(),
                    detail: e.to_string(),
                })?;
            let pred = compile_saved_filter(&content).map_err(|e| OptionsError::InvalidValue {
                name: "+filter".into(),
                detail: e.to_string(),
            })?;
            parts.push(pred);
        }

        for path in &self.filter_files {
            let content =
                std::fs::read_to_string(path).map_err(|e| OptionsError::InvalidValue {
                    name: "+filter-file".into(),
                    detail: e.to_string(),
                })?;
            let pred = compile_saved_filter(&content).map_err(|e| OptionsError::InvalidValue {
                name: "+filter-file".into(),
                detail: e.to_string(),
            })?;
            parts.push(pred);
        }

        let root = if parts.is_empty() {
            Predicate::True
        } else if parts.len() == 1 {
            parts.into_iter().next().unwrap()
        } else {
            Predicate::All(parts)
        };

        let auto_response =
            self.qr.is_none() && (predicate_requires_response(&root) || self.auto_response_view());
        let qr = effective_qr(self.qr, auto_response);

        let label = if let Some(p) = &self.preset {
            format!("preset={p}")
        } else if let Some(n) = &self.saved_filter {
            format!("filter={n}")
        } else if !self.filter_files.is_empty() {
            let names: Vec<String> = self
                .filter_files
                .iter()
                .map(|p| {
                    Path::new(p)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| p.clone())
                })
                .collect();
            format!("filter-file={}", names.join(","))
        } else if !self.filter_tokens.is_empty() {
            self.filter_tokens.join(" ")
        } else {
            String::new()
        };

        Ok(build_compiled(root, label, qr))
    }

    pub fn build_eval_context(
        &self,
        resolver: &dyn EndpointResolver,
        enrich: Option<Arc<EnrichHub>>,
    ) -> EvalContext {
        let mut endpoints = EndpointIndex::default();
        endpoints.merge(&EndpointIndex::from_tokens(&self.initiator, resolver));
        endpoints.merge(&EndpointIndex::from_tokens(&self.responder, resolver));
        endpoints.merge(&EndpointIndex::from_tokens(&self.src, resolver));
        endpoints.merge(&EndpointIndex::from_tokens(&self.dst, resolver));
        let unknown_tlds = self.known_tlds();
        EvalContext {
            endpoints,
            unknown_tlds,
            enrich,
            enrich_needs: self.enrichment_requirements(),
        }
    }

    pub fn build_enrich_hub(&self) -> Result<Arc<EnrichHub>, OptionsError> {
        EnrichHub::build(
            self.asn_db.clone(),
            self.geo_db.clone(),
            self.cidr_maps.clone(),
            self.csv_maps.clone(),
            self.enrich_cache,
            self.mmdb_driver.clone(),
            self.enrich_miss_default.clone(),
        )
        .map_err(|e| OptionsError::InvalidValue {
            name: "enrichment".into(),
            detail: e,
        })
    }

    pub fn enrichment_notices(&self, hub: &EnrichHub) -> SessionNotices {
        let needs = self.enrichment_requirements();
        let mut notices = SessionNotices::new();
        for line in hub.collect_startup_notices() {
            notices.push_line(line);
        }
        for line in hub.collect_capability_notices(needs.needs_city_data()) {
            notices.push_line(line);
        }
        for line in hub.collect_missing_db_notices(needs.needs_asn_db(), needs.needs_geo_db()) {
            notices.push_line(line);
        }
        notices
    }

    pub fn enrichment_requirements(&self) -> EnrichmentNeeds {
        let mut needs = EnrichmentNeeds::default();
        for view in &self.batch_views {
            needs.absorb_view(view);
        }
        for tok in &self.filter_tokens {
            needs.absorb_filter_token(tok);
        }
        needs
    }

    pub fn filter_search_dirs(&self) -> Vec<PathBuf> {
        let mut dirs = Vec::new();
        if let Some(config) = std::env::var_os("XDG_CONFIG_HOME") {
            dirs.push(PathBuf::from(config).join("cdt/flux/filters"));
        }
        dirs.push(PathBuf::from("/etc/cdt/flux/filters"));
        dirs
    }

    pub fn known_tlds(&self) -> Vec<String> {
        if let Some(path) = &self.tld_list_path {
            if let Ok(content) = std::fs::read_to_string(path) {
                return content
                    .lines()
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .map(|s| s.to_ascii_lowercase())
                    .collect();
            }
        }
        embedded_iana_tlds()
    }

    fn auto_response_view(&self) -> bool {
        self.batch_views.iter().any(|v| {
            matches!(
                v,
                ViewId::Ede
                    | ViewId::SrcXEde
                    | ViewId::LatencyDst
                    | ViewId::LatencySrc
                    | ViewId::LatencyQtype
                    | ViewId::LatencyClientAsn
                    | ViewId::LatencyServerAsn
            )
        })
    }
}

impl EnrichmentNeeds {
    fn absorb_view(&mut self, view: &ViewId) {
        match view {
            ViewId::ClientAsn | ViewId::LatencyClientAsn => self.client_asn = true,
            ViewId::ServerAsn | ViewId::LatencyServerAsn => self.server_asn = true,
            ViewId::ClientCountry => self.client_country = true,
            ViewId::ServerCountry => self.server_country = true,
            ViewId::ClientCity => self.client_city = true,
            ViewId::ServerCity => self.server_city = true,
            ViewId::Group(_) => {}
            _ => {}
        }
    }

    fn absorb_filter_token(&mut self, tok: &str) {
        let Some(rest) = tok.strip_prefix('+') else {
            return;
        };
        let field = filter_field_name_in_plus(rest);
        if field.starts_with("client-group:") {
            return;
        }
        match field {
            "client-asn" => self.client_asn = true,
            "server-asn" => self.server_asn = true,
            "client-country" => self.client_country = true,
            "server-country" => self.server_country = true,
            "client-city" => self.client_city = true,
            "server-city" => self.server_city = true,
            _ => {}
        }
    }
}
