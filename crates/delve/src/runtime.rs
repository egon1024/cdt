use std::sync::{Arc, Mutex};

use dns_cache::{ResponseCache, SqliteCache};
use dns_enrichment_cache::SqliteEnrichmentCache;
use dns_resolve::TraceTree;

use crate::config::DelveConfig;
use crate::default_session::{read_env_session, stale_delve_session_warning};
use crate::paths::DelvePaths;
use crate::retention::retention_label;
use crate::session::SessionStore;
use crate::session::{
    OpenSessionStore, SessionDocument, SessionError, SessionListItem, open_session_store,
};
use crate::trace_request::TraceRequest;

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum SessionReuseLookup {
    Reuse(SessionDocument),
    ExtendedMatch { id: String },
    NoMatch,
}

pub struct Runtime {
    pub paths: DelvePaths,
    pub config: DelveConfig,
    pub cache: Option<Arc<dyn ResponseCache>>,
    pub enrichment_cache: Option<Arc<SqliteEnrichmentCache>>,
    sessions: Mutex<OpenSessionStore>,
    pub warnings: Vec<String>,
}

impl Runtime {
    pub fn open_platform() -> Self {
        Self::open(DelvePaths::platform())
    }

    pub fn open(paths: DelvePaths) -> Self {
        let (config, config_warnings) = DelveConfig::load(&paths);
        let mut warnings = config_warnings;
        let session_report = open_session_store(&paths, config.session_retention);
        if let Some(warning) = session_report.fallback_warning {
            warnings.push(warning);
        }
        if session_report.purge_report.removed > 0 {
            warnings.push(format!(
                "purged {} sessions older than {}",
                session_report.purge_report.removed,
                retention_label(config.session_retention),
            ));
        }
        if session_report.purge_report.skipped_unparseable > 0 {
            warnings.push(format!(
                "warning: skipped {} sessions with unparseable timestamps during retention purge",
                session_report.purge_report.skipped_unparseable
            ));
        }

        let cache = match paths.ensure_cache_dir() {
            Ok(()) => match SqliteCache::open(&paths.cache_db) {
                Ok(cache) => Some(Arc::new(cache) as Arc<dyn ResponseCache>),
                Err(error) => {
                    warnings.push(format!(
                        "warning: response cache unavailable at {}: {}",
                        paths.cache_db.display(),
                        error
                    ));
                    None
                }
            },
            Err(error) => {
                warnings.push(format!(
                    "warning: response cache unavailable at {}: {}",
                    paths.cache_db.display(),
                    error
                ));
                None
            }
        };

        let enrichment_cache = match paths.ensure_data_dirs() {
            Ok(()) => match SqliteEnrichmentCache::open_with_ttl(
                &paths.enrichment_db,
                config.enrichment_cache_icmp_ttl_seconds,
            ) {
                Ok(cache) => Some(Arc::new(cache)),
                Err(error) => {
                    warnings.push(format!(
                        "warning: enrichment cache unavailable at {}: {}",
                        paths.enrichment_db.display(),
                        error
                    ));
                    None
                }
            },
            Err(error) => {
                warnings.push(format!(
                    "warning: enrichment cache unavailable at {}: {}",
                    paths.enrichment_db.display(),
                    error
                ));
                None
            }
        };

        Self {
            paths,
            config,
            cache,
            enrichment_cache,
            sessions: Mutex::new(session_report.store),
            warnings,
        }
    }

    pub fn emit_warnings(&self) {
        for warning in &self.warnings {
            eprintln!("{warning}");
        }
    }

    pub fn save_session(
        &self,
        result: &TraceTree,
        request: &TraceRequest,
        fresh: bool,
    ) -> Result<String, SessionError> {
        let id = crate::session::id::new_session_id();
        let mut document = SessionDocument::new(id.clone(), request.clone(), result.clone());
        document.capture_context = crate::capture::capture_context_from_config(&self.config);
        crate::enrichment::populate_after_trace(&mut document, result, self, fresh);
        self.sessions
            .lock()
            .expect("session lock")
            .save_document(document)
    }

    pub fn update_session(&self, document: &SessionDocument) -> Result<(), SessionError> {
        self.sessions.lock().expect("session lock").update(document)
    }

    pub fn find_matching_session(
        &self,
        request: &TraceRequest,
    ) -> Result<SessionReuseLookup, SessionError> {
        for item in self.list_sessions()? {
            let SessionListItem::Session(summary) = item else {
                continue;
            };
            let document = self.get_session(&summary.id)?;
            if !document
                .trees
                .iter()
                .any(|entry| request.matches_for_reuse(&entry.request))
            {
                continue;
            }
            if document.trees.len() > 1 || document.has_branches() {
                return Ok(SessionReuseLookup::ExtendedMatch { id: document.id });
            }
            return Ok(SessionReuseLookup::Reuse(document));
        }
        Ok(SessionReuseLookup::NoMatch)
    }

    pub fn default_session_id(&self) -> Result<String, SessionError> {
        if let Some(id) = read_env_session() {
            match self.get_session(&id) {
                Ok(_) => return Ok(id),
                Err(SessionError::NotFound { .. }) => {
                    eprintln!("{}", stale_delve_session_warning(&id));
                }
                Err(error) => return Err(error),
            }
        }
        self.most_recently_modified_session_id()
    }

    fn most_recently_modified_session_id(&self) -> Result<String, SessionError> {
        for item in self.list_sessions()? {
            if let SessionListItem::Session(summary) = item {
                return Ok(summary.id);
            }
        }
        Err(SessionError::NoSessions)
    }

    pub fn get_session(&self, id: &str) -> Result<SessionDocument, SessionError> {
        self.sessions.lock().expect("session lock").get(id)
    }

    pub fn list_sessions(&self) -> Result<Vec<SessionListItem>, SessionError> {
        self.sessions.lock().expect("session lock").list()
    }

    pub fn remove_session(&self, id: &str) -> Result<(), SessionError> {
        let resolved = self.get_session(id)?;
        self.sessions
            .lock()
            .expect("session lock")
            .remove(&resolved.id)?;
        Ok(())
    }

    pub fn pin_session(&self, id: &str) -> Result<(), SessionError> {
        self.sessions
            .lock()
            .expect("session lock")
            .set_pinned(id, true)
    }

    pub fn unpin_session(&self, id: &str) -> Result<(), SessionError> {
        self.sessions
            .lock()
            .expect("session lock")
            .set_pinned(id, false)
    }

    pub fn set_session_frozen(&self, id: &str, frozen: bool) -> Result<(), SessionError> {
        self.sessions
            .lock()
            .expect("session lock")
            .set_frozen(id, frozen)
    }

    pub fn export_sessions(
        &self,
        ids: &[String],
    ) -> Result<crate::session::SessionBundle, SessionError> {
        self.sessions
            .lock()
            .expect("session lock")
            .export_sessions(ids)
    }

    pub fn export_all_sessions(&self) -> Result<crate::session::SessionBundle, SessionError> {
        self.sessions
            .lock()
            .expect("session lock")
            .export_all_sessions()
    }

    pub fn import_session(
        &self,
        document: SessionDocument,
        options: crate::session::ImportSessionOptions,
    ) -> Result<crate::session::ImportSessionStatus, SessionError> {
        self.sessions
            .lock()
            .expect("session lock")
            .import_session(document, options)
    }

    pub fn purge_sessions(
        &self,
        id: Option<&str>,
        all: bool,
        dry_run: bool,
    ) -> Result<crate::retention::PurgeReport, SessionError> {
        let mut store = self.sessions.lock().expect("session lock");
        if let Some(id) = id {
            store.purge_session(id, dry_run)
        } else if all {
            store.purge_all(dry_run)
        } else {
            store.purge_by_retention(self.config.session_retention, dry_run)
        }
    }
}

#[cfg(test)]
mod degradation_tests {
    use super::*;
    use crate::session::SessionStore;
    use crate::trace_request::TraceRequest;
    use dns_resolve::{
        BranchIntent, HopOutcome, NodeOrigin, NodePath, TraceHop, TraceTree, TraceTreeRequest,
        build_linear_tree,
    };

    fn empty_tree(started_at: &str) -> TraceTree {
        build_linear_tree(
            vec![TraceHop {
                zone: ".".into(),
                server: "1.1.1.1".into(),
                server_name: None,
                qname: "example.com.".into(),
                qtype: "A".into(),
                transport: "udp".into(),
                rtt_ms: 1,
                rcode: "NOERROR".into(),
                nsid: None,
                ede_code: None,
                ede_text: None,
                referral_ns: vec![],
                glue: vec![],
                response: Default::default(),
                from_cache: false,
                outcome: HopOutcome::Answered,
            }],
            TraceTreeRequest {
                qname: "example.com.".into(),
                qtype: "A".into(),
                started_at: started_at.into(),
            },
        )
    }

    use dns_resolve::ResolvedAddressFamily;

    fn sample_request() -> TraceRequest {
        TraceRequest::from_options(&crate::dig_options::TraceOptions {
            qname: "example.com".into(),
            ..Default::default()
        })
    }

    #[test]
    fn falls_back_to_ndjson_when_sessions_db_unwritable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = DelvePaths::from_root(dir.path());
        std::fs::create_dir_all(&paths.data_dir).expect("data dir");
        let sessions_db = paths.data_dir.join("sessions.sqlite");
        std::fs::write(&sessions_db, "not sqlite").expect("write");
        let report =
            crate::session::open_session_store(&paths, crate::config::SessionRetention::Never);
        assert!(report.fallback_warning.is_some());
        let mut store = report.store;
        let id = store
            .save(&empty_tree("2026-08-25T00:00:00Z"), &sample_request())
            .expect("save via ndjson");
        assert!(store.get(&id).is_ok());
    }

    #[test]
    fn warns_when_cache_db_corrupt() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = DelvePaths::from_root(dir.path());
        std::fs::create_dir_all(&paths.cache_dir).expect("cache dir");
        std::fs::write(&paths.cache_db, "corrupt").expect("write corrupt");
        let runtime = Runtime::open(paths);
        assert!(runtime.cache.is_none());
        assert!(
            runtime
                .warnings
                .iter()
                .any(|w| w.contains("response cache"))
        );
    }

    #[test]
    fn find_matching_session_returns_most_recent_match() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = DelvePaths::from_root(dir.path());
        let runtime = Runtime::open(paths);
        let request = sample_request();
        let first = runtime
            .save_session(&empty_tree("2026-08-25T00:00:00Z"), &request, false)
            .expect("first");
        let second = runtime
            .save_session(&empty_tree("2026-08-25T01:00:00Z"), &request, false)
            .expect("second");
        let matched = match runtime.find_matching_session(&request).expect("find") {
            SessionReuseLookup::Reuse(document) => document,
            other => panic!("expected reuse, got {other:?}"),
        };
        assert_eq!(matched.id, second);
        assert_ne!(matched.id, first);
    }

    #[test]
    fn find_matching_session_refuses_branched_session() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = DelvePaths::from_root(dir.path());
        let runtime = Runtime::open(paths);
        let request = sample_request();
        let id = runtime
            .save_session(&empty_tree("2026-08-25T00:00:00Z"), &request, false)
            .expect("save");
        let mut document = runtime.get_session(&id).expect("get");
        document.trees[0].tree.root.origin = NodeOrigin::Branch {
            at: NodePath::root(0),
            intent: BranchIntent::ExpandCut,
            at_time: "2026-08-25T01:00:00Z".into(),
        };
        runtime.update_session(&document).expect("update");
        let lookup = runtime.find_matching_session(&request).expect("find");
        assert_eq!(lookup, SessionReuseLookup::ExtendedMatch { id: id.clone() });
    }

    #[test]
    fn find_matching_session_refuses_multi_tree_session() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = DelvePaths::from_root(dir.path());
        let runtime = Runtime::open(paths);
        let request = sample_request();
        let id = runtime
            .save_session(&empty_tree("2026-08-25T00:00:00Z"), &request, false)
            .expect("save");
        let mut document = runtime.get_session(&id).expect("get");
        document.trees.push(crate::session::SessionTree {
            request: request.clone(),
            tree: empty_tree("2026-08-25T02:00:00Z"),
        });
        runtime.update_session(&document).expect("update");
        let lookup = runtime.find_matching_session(&request).expect("find");
        assert_eq!(lookup, SessionReuseLookup::ExtendedMatch { id: id.clone() });
    }

    #[test]
    fn find_matching_session_refuses_different_expansion_policy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = DelvePaths::from_root(dir.path());
        let runtime = Runtime::open(paths);
        let request = sample_request().with_resolved_family(ResolvedAddressFamily::Both);
        runtime
            .save_session(&empty_tree("2026-08-25T00:00:00Z"), &request, false)
            .expect("save");
        let mut none_request = request.clone();
        none_request.expansion = dns_resolve::ExpansionPolicy::None;
        let lookup = runtime.find_matching_session(&none_request).expect("find");
        assert_eq!(lookup, SessionReuseLookup::NoMatch);
    }

    #[test]
    fn find_matching_session_refuses_different_resolved_family() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = DelvePaths::from_root(dir.path());
        let runtime = Runtime::open(paths);
        let request = sample_request().with_resolved_family(ResolvedAddressFamily::V4);
        runtime
            .save_session(&empty_tree("2026-08-25T00:00:00Z"), &request, false)
            .expect("save");
        let both_request = sample_request().with_resolved_family(ResolvedAddressFamily::Both);
        let lookup = runtime.find_matching_session(&both_request).expect("find");
        assert_eq!(lookup, SessionReuseLookup::NoMatch);
    }

    #[test]
    fn find_matching_session_reuses_same_resolved_family() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = DelvePaths::from_root(dir.path());
        let runtime = Runtime::open(paths);
        let request = sample_request().with_resolved_family(ResolvedAddressFamily::V4);
        let id = runtime
            .save_session(&empty_tree("2026-08-25T00:00:00Z"), &request, false)
            .expect("save");
        let lookup = runtime.find_matching_session(&request).expect("find");
        match lookup {
            SessionReuseLookup::Reuse(document) => assert_eq!(document.id, id),
            other => panic!("expected reuse, got {other:?}"),
        }
    }

    #[test]
    fn default_session_is_most_recently_modified() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = DelvePaths::from_root(dir.path());
        let runtime = Runtime::open(paths);
        let request = sample_request();
        let older = runtime
            .save_session(&empty_tree("2026-08-25T00:00:00Z"), &request, false)
            .expect("older");
        let newer = runtime
            .save_session(&empty_tree("2026-08-25T01:00:00Z"), &request, false)
            .expect("newer");
        assert_eq!(runtime.default_session_id().expect("default"), newer);
        assert_ne!(runtime.default_session_id().expect("default"), older);
    }

    #[test]
    fn default_session_prefers_delve_session_env() {
        let _guard = crate::default_session::test_env_session_lock();
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = DelvePaths::from_root(dir.path());
        let runtime = Runtime::open(paths);
        let request = sample_request();
        let older = runtime
            .save_session(&empty_tree("2026-08-25T00:00:00Z"), &request, false)
            .expect("older");
        let newer = runtime
            .save_session(&empty_tree("2026-08-25T01:00:00Z"), &request, false)
            .expect("newer");
        assert_ne!(older, newer, "saved sessions need distinct ids");

        unsafe {
            std::env::set_var(crate::default_session::DELVE_SESSION_ENV, &older);
        }

        let default_id = runtime.default_session_id().expect("default");
        assert_eq!(default_id, older);
        assert_ne!(default_id, newer);

        unsafe {
            std::env::remove_var(crate::default_session::DELVE_SESSION_ENV);
        }
    }

    #[test]
    fn stale_delve_session_falls_through_to_most_recently_modified() {
        let _guard = crate::default_session::test_env_session_lock();
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = DelvePaths::from_root(dir.path());
        let runtime = Runtime::open(paths);
        let request = sample_request();
        let id = runtime
            .save_session(&empty_tree("2026-08-25T00:00:00Z"), &request, false)
            .expect("save");

        unsafe {
            std::env::set_var(
                crate::default_session::DELVE_SESSION_ENV,
                "01JSTALEDELVESESSION",
            );
        }

        assert_eq!(runtime.default_session_id().expect("default"), id);

        unsafe {
            std::env::remove_var(crate::default_session::DELVE_SESSION_ENV);
        }
    }

    #[test]
    fn stale_delve_session_without_sessions_errors() {
        let _guard = crate::default_session::test_env_session_lock();
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = DelvePaths::from_root(dir.path());
        let runtime = Runtime::open(paths);

        unsafe {
            std::env::set_var(
                crate::default_session::DELVE_SESSION_ENV,
                "01JSTALEDELVESESSION",
            );
        }

        assert!(matches!(
            runtime.default_session_id(),
            Err(SessionError::NoSessions)
        ));

        unsafe {
            std::env::remove_var(crate::default_session::DELVE_SESSION_ENV);
        }
    }

    #[test]
    fn default_session_follows_updated_at_after_branch() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = DelvePaths::from_root(dir.path());
        let runtime = Runtime::open(paths);
        let request = sample_request();
        let older = runtime
            .save_session(&empty_tree("2026-08-25T00:00:00Z"), &request, false)
            .expect("older");
        let newer = runtime
            .save_session(&empty_tree("2026-08-25T01:00:00Z"), &request, false)
            .expect("newer");
        let mut document = runtime.get_session(&older).expect("get older");
        document.touch_updated_at();
        runtime.update_session(&document).expect("update");
        assert_eq!(runtime.default_session_id().expect("default"), older);
        assert_ne!(runtime.default_session_id().expect("default"), newer);
    }
}
