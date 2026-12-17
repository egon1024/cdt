use std::borrow::Cow;
use std::path::PathBuf;
use std::time::Duration;

use thiserror::Error;

use crate::capture::PortSet;
use crate::filter::QrSelection;
use crate::flow::{DefragMode, TcpMode};
use crate::scale::memory::{effective_mem_limit, parse_mem_limit};
use crate::scale::overload::OverloadPolicy;
use crate::scale::workers::QueuePolicy;

#[path = "options_filter.rs"]
mod options_filter;

#[derive(Debug, Clone)]
pub struct FluxOptions {
    pub family: AddressFamily,
    pub window: WindowMode,
    pub late_grace: Duration,
    pub late_policy: LatePolicy,
    pub flow_buckets: u32,
    pub flow_threads: u32,
    pub max_flow_threads: u32,
    pub dns_ports: PortSet,
    pub exclude_iface: Vec<String>,
    pub promisc: bool,
    pub workers: usize,
    pub queue_policy: QueuePolicy,
    pub mem_limit_bytes: Option<usize>,
    pub overload_policy: OverloadPolicy,
    pub batch_views: Vec<ViewId>,
    pub batch_limit: usize,
    /// Live TUI refresh rate (updates per second); default 1 Hz.
    pub tui_hz: u32,
    /// Emit batch tables on stdout for live capture (no ratatui); for scripts and G7-style labs.
    pub no_tui: bool,
    pub events: EventsMode,
    pub events_interval: Option<Duration>,
    pub filter_tokens: Vec<String>,
    pub preset: Option<String>,
    pub saved_filter: Option<String>,
    pub filter_files: Vec<String>,
    pub qr: Option<QrSelection>,
    pub initiator: Vec<String>,
    pub responder: Vec<String>,
    pub src: Vec<String>,
    pub dst: Vec<String>,
    pub start_bound: Option<f64>,
    pub end_bound: Option<f64>,
    pub key_cap: usize,
    pub tld_list_path: Option<String>,
    pub ede_show_no_ede: bool,
    pub ede_split_extra: bool,
    pub defrag: DefragMode,
    pub defrag_max_datagrams: usize,
    pub defrag_max_fragments: usize,
    pub defrag_timeout: Duration,
    pub tcp: TcpMode,
    pub tcp_max_connections: usize,
    pub tcp_max_buffer: usize,
    pub tcp_idle_timeout: Duration,
    pub tcp_max_faults: u32,
    pub pairing: bool,
    pub pair_timeout: Duration,
    pub pair_max: usize,
    pub dedup: bool,
    pub dedup_window: Duration,
    pub rate_mode: RateMode,
    pub view_sort: ViewSort,
    pub asn_db: Option<PathBuf>,
    pub geo_db: Option<PathBuf>,
    pub mmdb_driver: Option<String>,
    pub enrich_miss_default: Option<String>,
    /// When true, enrichment tables include an `(unknown)` row from miss counters.
    pub enrich_show_unknown: bool,
    pub enrich_cache: bool,
    pub cidr_maps: Vec<(String, PathBuf)>,
    pub csv_maps: Vec<(String, PathBuf)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RateMode {
    #[default]
    Window,
    Tick,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ViewSort {
    #[default]
    Count,
    Rate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressFamily {
    Auto,
    V4,
    V6,
    Both,
}

#[derive(Debug, Clone)]
pub enum WindowMode {
    Seconds(u64),
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LatePolicy {
    Correct,
    Drop,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ViewId {
    Sources,
    Destinations,
    Qtype,
    Rcode,
    Opcode,
    QnameLevel(u8),
    SrcXQname(u8),
    Ede,
    SrcXEde,
    Interface,
    Vlan,
    Transport,
    LatencyDst,
    LatencySrc,
    LatencyQtype,
    LatencyClientAsn,
    LatencyServerAsn,
    ClientAsn,
    ServerAsn,
    ClientCountry,
    ServerCountry,
    ClientCity,
    ServerCity,
    Group(String),
}

impl ViewId {
    /// Short label for the live TUI view picker and Tab cycle.
    pub fn events_slug(&self) -> String {
        match self {
            Self::Sources => "src".into(),
            Self::Destinations => "dst".into(),
            Self::Qtype => "qtype".into(),
            Self::Rcode => "rcode".into(),
            Self::Opcode => "opcode".into(),
            Self::QnameLevel(n) => n.to_string(),
            Self::SrcXQname(n) => format!("src-x-qname-{n}"),
            Self::Ede => "ede".into(),
            Self::SrcXEde => "src-x-ede".into(),
            Self::Interface => "iface".into(),
            Self::Vlan => "vlan".into(),
            Self::Transport => "transport".into(),
            Self::LatencyDst => "latency-dst".into(),
            Self::LatencySrc => "latency-src".into(),
            Self::LatencyQtype => "latency-qtype".into(),
            Self::LatencyClientAsn => "latency-client-asn".into(),
            Self::LatencyServerAsn => "latency-server-asn".into(),
            Self::ClientAsn => "client-asn".into(),
            Self::ServerAsn => "server-asn".into(),
            Self::ClientCountry => "client-country".into(),
            Self::ServerCountry => "server-country".into(),
            Self::ClientCity => "client-city".into(),
            Self::ServerCity => "server-city".into(),
            Self::Group(name) => format!("group:{name}"),
        }
    }

    pub fn tui_label(&self) -> String {
        match self {
            Self::Sources => "Sources".into(),
            Self::Destinations => "Destinations".into(),
            Self::Qtype => "Qtype".into(),
            Self::Rcode => "Rcode".into(),
            Self::Opcode => "Opcode".into(),
            Self::QnameLevel(n) => format!("QName level {n}"),
            Self::SrcXQname(n) => format!("Source × qname level {n}"),
            Self::Ede => "EDE codes".into(),
            Self::SrcXEde => "Source × EDE".into(),
            Self::Interface => "Interfaces".into(),
            Self::Vlan => "VLAN".into(),
            Self::Transport => "Transport".into(),
            Self::LatencyDst => "Latency by destination".into(),
            Self::LatencySrc => "Latency by source".into(),
            Self::LatencyQtype => "Latency by qtype".into(),
            Self::LatencyClientAsn => "Latency by client ASN".into(),
            Self::LatencyServerAsn => "Latency by server ASN".into(),
            Self::ClientAsn => "Client ASN".into(),
            Self::ServerAsn => "Server ASN".into(),
            Self::ClientCountry => "Client country".into(),
            Self::ServerCountry => "Server country".into(),
            Self::ClientCity => "Client city".into(),
            Self::ServerCity => "Server city".into(),
            Self::Group(name) => format!("Client group ({name})"),
        }
    }

    /// Views that count DNS responses (EDE, latency, …) when `+qr` is not set.
    pub fn uses_response_population(&self) -> bool {
        self.is_latency_view() || matches!(self, Self::Ede | Self::SrcXEde)
    }

    pub fn is_latency_view(&self) -> bool {
        matches!(
            self,
            Self::LatencyDst
                | Self::LatencySrc
                | Self::LatencyQtype
                | Self::LatencyClientAsn
                | Self::LatencyServerAsn
        )
    }

    /// Scrollable TUI view picker (`v`) and Tab cycle; enrichment rows follow active needs.
    pub fn tui_picker_lines(
        needs: &crate::enrich::EnrichmentNeeds,
        options: &FluxOptions,
    ) -> Vec<TuiViewPickerLine> {
        let mut out = vec![
            TuiViewPickerLine::Section("DNS names & codes"),
            TuiViewPickerLine::View(Self::Sources),
            TuiViewPickerLine::View(Self::Destinations),
            TuiViewPickerLine::View(Self::Qtype),
            TuiViewPickerLine::View(Self::Rcode),
            TuiViewPickerLine::View(Self::Opcode),
        ];
        out.push(TuiViewPickerLine::Section("QName levels"));
        for level in 1..=9u8 {
            out.push(TuiViewPickerLine::View(Self::QnameLevel(level)));
        }
        out.push(TuiViewPickerLine::Section("Capture"));
        out.extend([
            TuiViewPickerLine::View(Self::Interface),
            TuiViewPickerLine::View(Self::Vlan),
            TuiViewPickerLine::View(Self::Transport),
            TuiViewPickerLine::View(Self::Ede),
        ]);
        let asn_db = options.asn_db.is_some();
        let geo_db = options.geo_db.is_some();
        if needs.has_enrichment_views() || asn_db || geo_db {
            out.push(TuiViewPickerLine::Section("Enrichment"));
            if needs.client_asn || asn_db {
                out.push(TuiViewPickerLine::View(Self::ClientAsn));
            }
            if needs.server_asn || asn_db {
                out.push(TuiViewPickerLine::View(Self::ServerAsn));
            }
            if needs.client_country || geo_db {
                out.push(TuiViewPickerLine::View(Self::ClientCountry));
            }
            if needs.server_country || geo_db {
                out.push(TuiViewPickerLine::View(Self::ServerCountry));
            }
            if needs.client_city || geo_db {
                out.push(TuiViewPickerLine::View(Self::ClientCity));
            }
            if needs.server_city || geo_db {
                out.push(TuiViewPickerLine::View(Self::ServerCity));
            }
        }
        let groups = active_group_views(options);
        if !groups.is_empty() {
            out.push(TuiViewPickerLine::Section("Client groups (active)"));
            for g in groups {
                out.push(TuiViewPickerLine::View(g));
            }
        }
        if options.pairing {
            out.push(TuiViewPickerLine::Section("Latency"));
            out.extend([
                TuiViewPickerLine::View(Self::LatencyDst),
                TuiViewPickerLine::View(Self::LatencySrc),
                TuiViewPickerLine::View(Self::LatencyQtype),
            ]);
            if needs.client_asn {
                out.push(TuiViewPickerLine::View(Self::LatencyClientAsn));
            }
            if needs.server_asn {
                out.push(TuiViewPickerLine::View(Self::LatencyServerAsn));
            }
        }
        out
    }

    pub fn tui_cycle_views(
        needs: &crate::enrich::EnrichmentNeeds,
        options: &FluxOptions,
    ) -> Vec<Self> {
        Self::tui_picker_lines(needs, options)
            .into_iter()
            .filter_map(|line| match line {
                TuiViewPickerLine::View(v) => Some(v),
                TuiViewPickerLine::Section(_) => None,
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TuiViewPickerLine {
    Section(&'static str),
    View(ViewId),
}

fn active_group_views(options: &FluxOptions) -> Vec<ViewId> {
    let mut names: Vec<String> = options
        .batch_views
        .iter()
        .filter_map(|v| match v {
            ViewId::Group(n) => Some(n.clone()),
            _ => None,
        })
        .collect();
    for tok in &options.filter_tokens {
        let Some(rest) = tok.strip_prefix('+') else {
            continue;
        };
        let field = rest.split(&['=', '>', '<', '~'][..]).next().unwrap_or(rest);
        if let Some(name) = field.strip_prefix("client-group:") {
            names.push(name.to_string());
        }
    }
    names.sort();
    names.dedup();
    names.into_iter().map(ViewId::Group).collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventsMode {
    Off,
    Stdout,
    File(String),
}

#[derive(Debug, Error)]
pub enum OptionsError {
    #[error("unknown option: {0}")]
    Unknown(String),

    #[error("invalid value for {name}: {detail}")]
    InvalidValue { name: String, detail: String },

    #[error("required value missing for {0}")]
    MissingValue(String),
}

impl Default for FluxOptions {
    fn default() -> Self {
        Self {
            family: AddressFamily::Auto,
            window: WindowMode::Seconds(30),
            late_grace: Duration::from_millis(250),
            late_policy: LatePolicy::Correct,
            flow_buckets: 0,
            flow_threads: 1,
            max_flow_threads: default_max_flow_threads(),
            dns_ports: PortSet::dns_default(),
            exclude_iface: Vec::new(),
            promisc: false,
            workers: 1,
            queue_policy: QueuePolicy::default(),
            mem_limit_bytes: None,
            overload_policy: OverloadPolicy::default(),
            batch_views: vec![ViewId::Sources, ViewId::Qtype, ViewId::QnameLevel(2)],
            batch_limit: 50,
            tui_hz: 1,
            no_tui: false,
            events: EventsMode::Off,
            events_interval: None,
            filter_tokens: Vec::new(),
            preset: None,
            saved_filter: None,
            filter_files: Vec::new(),
            qr: None,
            initiator: Vec::new(),
            responder: Vec::new(),
            src: Vec::new(),
            dst: Vec::new(),
            start_bound: None,
            end_bound: None,
            key_cap: 50,
            tld_list_path: None,
            ede_show_no_ede: false,
            ede_split_extra: false,
            defrag: DefragMode::On,
            defrag_max_datagrams: 512,
            defrag_max_fragments: 32,
            defrag_timeout: Duration::from_secs(30),
            tcp: TcpMode::Full,
            tcp_max_connections: 2048,
            tcp_max_buffer: 64 * 1024,
            tcp_idle_timeout: Duration::from_secs(120),
            tcp_max_faults: 3,
            pairing: false,
            pair_timeout: Duration::from_secs(5),
            pair_max: 10_000,
            dedup: false,
            dedup_window: Duration::from_millis(5),
            rate_mode: RateMode::Window,
            view_sort: ViewSort::Count,
            asn_db: None,
            geo_db: None,
            mmdb_driver: None,
            enrich_miss_default: None,
            enrich_show_unknown: false,
            enrich_cache: true,
            cidr_maps: Vec::new(),
            csv_maps: Vec::new(),
        }
    }
}

impl FluxOptions {
    pub fn parse(tokens: &[String]) -> Result<Self, OptionsError> {
        let mut opts = Self::default();
        crate::enrich::config::merge_enrichment_defaults(
            &mut opts.asn_db,
            &mut opts.geo_db,
            &mut opts.mmdb_driver,
            &mut opts.enrich_miss_default,
        );
        let mut from_file = false;
        let mut passthrough_filters: Vec<String> = Vec::new();
        for tok in tokens {
            if tok == "-4" {
                opts.family = AddressFamily::V4;
                continue;
            }
            if tok == "-6" {
                opts.family = AddressFamily::V6;
                continue;
            }
            if let Some(rest) = tok.strip_prefix('+') {
                if is_filter_token(rest) {
                    passthrough_filters.push(tok.clone());
                    continue;
                }
                parse_plus_option(rest, &mut opts, &mut from_file)?;
            } else if !tok.is_empty() {
                if tok == "-i" || tok == "-r" || tok.starts_with("-i") || tok.starts_with("-r") {
                    return Err(OptionsError::Unknown(format!(
                        "{tok} must appear before + options (example: flux watch -i lo +window=10s)"
                    )));
                }
                return Err(OptionsError::Unknown(tok.clone()));
            }
        }
        if from_file {
            opts.window = WindowMode::All;
        }
        opts.filter_tokens = passthrough_filters;
        Ok(opts)
    }

    pub fn within_time_bounds(&self, ts_secs: f64) -> bool {
        if let Some(start) = self.start_bound {
            if ts_secs < start {
                return false;
            }
        }
        if let Some(end) = self.end_bound {
            if ts_secs > end {
                return false;
            }
        }
        true
    }

    pub fn events_to_stdout(&self) -> bool {
        matches!(self.events, EventsMode::Stdout)
    }

    pub fn events_active(&self) -> bool {
        !matches!(self.events, EventsMode::Off)
    }

    pub fn events_interval(&self) -> Duration {
        self.events_interval.unwrap_or(Duration::from_secs(1))
    }

    pub fn replay_events_interval_secs(&self) -> Option<u64> {
        self.events_interval.map(|d| d.as_secs().max(1))
    }

    pub fn options_overrode_window(&self) -> bool {
        !matches!(self.window, WindowMode::Seconds(30))
    }

    pub fn effective_flow_threads(&self) -> u32 {
        self.flow_threads.max(1)
    }

    pub fn uses_split_pipeline(&self, listener_count: usize) -> bool {
        listener_count > 1 || self.effective_flow_threads() > 1 || self.workers > 1
    }

    /// Live capture threads separate from the TUI when fanout or scale pools are active.
    pub fn uses_split_capture(&self, listeners: &[crate::capture::ListenerSpec]) -> bool {
        self.uses_split_pipeline(listeners.len()) || listeners.iter().any(|l| l.capture_threads > 1)
    }

    pub fn memory_limit_bytes(&self) -> usize {
        effective_mem_limit(self.mem_limit_bytes)
    }

    pub fn effective_flow_buckets(&self) -> (u32, Option<u32>) {
        let requested = if self.flow_buckets == 0 {
            let raw = 64u32.saturating_mul(self.max_flow_threads).max(64);
            next_pow2(raw).clamp(256, 65536)
        } else {
            self.flow_buckets
        };
        let actual = next_pow2(requested).clamp(256, 65536);
        let notice = if actual != requested {
            Some(requested)
        } else {
            None
        };
        (actual, notice)
    }
}

fn parse_plus_option(
    rest: &str,
    opts: &mut FluxOptions,
    from_file: &mut bool,
) -> Result<(), OptionsError> {
    let (key, value) = split_key_value(rest);
    match key {
        "family" => {
            let v = require_value(key, value)?;
            opts.family = match v {
                "auto" => AddressFamily::Auto,
                "v4" | "ipv4" => AddressFamily::V4,
                "v6" | "ipv6" => AddressFamily::V6,
                "both" => AddressFamily::Both,
                _ => {
                    return Err(OptionsError::InvalidValue {
                        name: key.into(),
                        detail: format!("expected auto, v4, v6, or both, got {v}"),
                    });
                }
            };
        }
        "window" => {
            let v = require_value(key, value)?;
            if v == "all" {
                opts.window = WindowMode::All;
            } else if let Some(secs) = v.strip_suffix('s') {
                let n: u64 = secs.parse().map_err(|_| OptionsError::InvalidValue {
                    name: key.into(),
                    detail: v.into(),
                })?;
                opts.window = WindowMode::Seconds(n);
            } else {
                let n: u64 = v.parse().map_err(|_| OptionsError::InvalidValue {
                    name: key.into(),
                    detail: v.into(),
                })?;
                opts.window = WindowMode::Seconds(n);
            }
        }
        "late-grace" => {
            let v = require_value(key, value)?;
            let ms: u64 = if let Some(s) = v.strip_suffix("ms") {
                s.parse().map_err(|_| OptionsError::InvalidValue {
                    name: key.into(),
                    detail: v.into(),
                })?
            } else if let Some(s) = v.strip_suffix('s') {
                s.parse::<u64>()
                    .map_err(|_| OptionsError::InvalidValue {
                        name: key.into(),
                        detail: v.into(),
                    })?
                    .saturating_mul(1000)
            } else {
                v.parse().map_err(|_| OptionsError::InvalidValue {
                    name: key.into(),
                    detail: v.into(),
                })?
            };
            opts.late_grace = Duration::from_millis(ms);
        }
        "late" => {
            let v = require_value(key, value)?;
            opts.late_policy = match v {
                "correct" => LatePolicy::Correct,
                "drop" => LatePolicy::Drop,
                _ => {
                    return Err(OptionsError::InvalidValue {
                        name: key.into(),
                        detail: "expected correct or drop".into(),
                    });
                }
            };
        }
        "flow-buckets" => {
            let v = require_value(key, value)?;
            opts.flow_buckets = v.parse().map_err(|_| OptionsError::InvalidValue {
                name: key.into(),
                detail: v.into(),
            })?;
        }
        "flow-threads" => {
            let v = require_value(key, value)?;
            opts.flow_threads = v.parse().map_err(|_| OptionsError::InvalidValue {
                name: key.into(),
                detail: v.into(),
            })?;
        }
        "max-flow-threads" => {
            let v = require_value(key, value)?;
            opts.max_flow_threads = v.parse().map_err(|_| OptionsError::InvalidValue {
                name: key.into(),
                detail: v.into(),
            })?;
        }
        "port" => {
            let v = require_value(key, value)?;
            opts.dns_ports = PortSet::parse(v).map_err(|e| OptionsError::InvalidValue {
                name: key.into(),
                detail: e.to_string(),
            })?;
        }
        "exclude-iface" => {
            let v = require_value(key, value)?;
            opts.exclude_iface = split_csv(v);
        }
        "promisc" => {
            opts.promisc = true;
        }
        "no-tui" => {
            opts.no_tui = true;
        }
        "workers" => {
            let v = require_value(key, value)?;
            opts.workers = v.parse().map_err(|_| OptionsError::InvalidValue {
                name: key.into(),
                detail: v.into(),
            })?;
        }
        "queue" => {
            let v = require_value(key, value)?;
            opts.queue_policy = QueuePolicy::parse(v).map_err(|e| OptionsError::InvalidValue {
                name: key.into(),
                detail: e,
            })?;
        }
        "mem" => {
            let v = require_value(key, value)?;
            opts.mem_limit_bytes =
                Some(parse_mem_limit(v).map_err(|e| OptionsError::InvalidValue {
                    name: key.into(),
                    detail: e,
                })?);
        }
        "overload" => {
            let v = require_value(key, value)?;
            opts.overload_policy =
                OverloadPolicy::parse(v).map_err(|e| OptionsError::InvalidValue {
                    name: key.into(),
                    detail: e,
                })?;
        }
        "views" => {
            let v = require_value(key, value)?;
            opts.batch_views = parse_view_list(v)?;
        }
        "limit" => {
            let v = require_value(key, value)?;
            opts.batch_limit = v.parse().map_err(|_| OptionsError::InvalidValue {
                name: key.into(),
                detail: v.into(),
            })?;
        }
        "tui-hz" => {
            let v = require_value(key, value)?;
            let hz: u32 = v.parse().map_err(|_| OptionsError::InvalidValue {
                name: key.into(),
                detail: v.into(),
            })?;
            if hz == 0 {
                return Err(OptionsError::InvalidValue {
                    name: key.into(),
                    detail: "must be at least 1".into(),
                });
            }
            opts.tui_hz = hz;
        }
        "events" => match value {
            None => opts.events = EventsMode::Stdout,
            Some("") | Some("-") => opts.events = EventsMode::Stdout,
            Some(path) => opts.events = EventsMode::File(path.to_string()),
        },
        "events-interval" => {
            let v = require_value(key, value)?;
            let d = parse_duration_positive(v).map_err(|detail| OptionsError::InvalidValue {
                name: key.into(),
                detail,
            })?;
            if d.is_zero() {
                return Err(OptionsError::InvalidValue {
                    name: key.into(),
                    detail: "must be greater than zero".into(),
                });
            }
            opts.events_interval = Some(d);
        }
        "preset" => {
            let v = require_value(key, value)?;
            opts.preset = Some(v.into());
        }
        "filter" => {
            let v = require_value(key, value)?;
            opts.saved_filter = Some(v.into());
        }
        "filter-file" => {
            let v = require_value(key, value)?;
            opts.filter_files.push(v.into());
        }
        "qr" => {
            let v = require_value(key, value)?;
            opts.qr = Some(parse_qr(v)?);
        }
        "initiator" | "responder" | "src" | "dst" => {
            let v = require_value(key, value)?;
            let target = match key {
                "initiator" => &mut opts.initiator,
                "responder" => &mut opts.responder,
                "src" => &mut opts.src,
                "dst" => &mut opts.dst,
                _ => unreachable!(),
            };
            target.extend(split_csv(v));
        }
        "start" | "end" => {
            let v = require_value(key, value)?;
            let ts = parse_time_bound(v)?;
            if key == "start" {
                opts.start_bound = Some(ts);
            } else {
                opts.end_bound = Some(ts);
            }
        }
        "key-cap" => {
            let v = require_value(key, value)?;
            opts.key_cap = v.parse().map_err(|_| OptionsError::InvalidValue {
                name: key.into(),
                detail: v.into(),
            })?;
        }
        "tld-list" => {
            let v = require_value(key, value)?;
            opts.tld_list_path = Some(v.into());
        }
        "defrag" => {
            let v = require_value(key, value)?;
            opts.defrag = match v {
                "on" => DefragMode::On,
                "off" => DefragMode::Off,
                _ => {
                    return Err(OptionsError::InvalidValue {
                        name: key.into(),
                        detail: "expected on or off".into(),
                    });
                }
            };
        }
        "tcp" => {
            let v = require_value(key, value)?;
            opts.tcp = match v {
                "off" => TcpMode::Off,
                "simple" => TcpMode::Simple,
                "full" => TcpMode::Full,
                _ => {
                    return Err(OptionsError::InvalidValue {
                        name: key.into(),
                        detail: "expected off, simple, or full".into(),
                    });
                }
            };
        }
        "pairing" => {
            let v = require_value(key, value)?;
            opts.pairing = match v {
                "on" | "true" | "1" => true,
                "off" | "false" | "0" => false,
                _ => {
                    return Err(OptionsError::InvalidValue {
                        name: key.into(),
                        detail: "expected on or off".into(),
                    });
                }
            };
        }
        "pair-timeout" => {
            let v = require_value(key, value)?;
            let ms: u64 = if let Some(s) = v.strip_suffix("ms") {
                s.parse().map_err(|_| OptionsError::InvalidValue {
                    name: key.into(),
                    detail: v.into(),
                })?
            } else if let Some(s) = v.strip_suffix('s') {
                s.parse::<u64>()
                    .map_err(|_| OptionsError::InvalidValue {
                        name: key.into(),
                        detail: v.into(),
                    })?
                    .saturating_mul(1000)
            } else {
                v.parse::<u64>()
                    .map_err(|_| OptionsError::InvalidValue {
                        name: key.into(),
                        detail: v.into(),
                    })?
                    .saturating_mul(1000)
            };
            opts.pair_timeout = Duration::from_millis(ms);
        }
        "pair-max" => {
            let v = require_value(key, value)?;
            opts.pair_max = v.parse().map_err(|_| OptionsError::InvalidValue {
                name: key.into(),
                detail: v.into(),
            })?;
        }
        "dedup" => {
            opts.dedup = match value {
                None | Some("") | Some("-") => true,
                Some("on" | "true" | "1") => true,
                Some("off" | "false" | "0") => false,
                Some(other) => {
                    return Err(OptionsError::InvalidValue {
                        name: key.into(),
                        detail: other.into(),
                    });
                }
            };
        }
        "dedup-window" => {
            let v = require_value(key, value)?;
            let ms: u64 = if let Some(s) = v.strip_suffix("ms") {
                s.parse().map_err(|_| OptionsError::InvalidValue {
                    name: key.into(),
                    detail: v.into(),
                })?
            } else if let Some(s) = v.strip_suffix('s') {
                s.parse::<u64>()
                    .map_err(|_| OptionsError::InvalidValue {
                        name: key.into(),
                        detail: v.into(),
                    })?
                    .saturating_mul(1000)
            } else {
                v.parse().map_err(|_| OptionsError::InvalidValue {
                    name: key.into(),
                    detail: v.into(),
                })?
            };
            opts.dedup_window = Duration::from_millis(ms);
        }
        "rate" => {
            let v = require_value(key, value)?;
            opts.rate_mode = match v {
                "window" => RateMode::Window,
                "tick" => RateMode::Tick,
                _ => {
                    return Err(OptionsError::InvalidValue {
                        name: key.into(),
                        detail: "expected window or tick".into(),
                    });
                }
            };
        }
        "sort" => {
            let v = require_value(key, value)?;
            opts.view_sort = match v {
                "count" => ViewSort::Count,
                "rate" => ViewSort::Rate,
                _ => {
                    return Err(OptionsError::InvalidValue {
                        name: key.into(),
                        detail: "expected count or rate".into(),
                    });
                }
            };
        }
        "asn-db" => {
            let v = require_value(key, value)?;
            opts.asn_db = Some(PathBuf::from(v));
        }
        "geo-db" => {
            let v = require_value(key, value)?;
            opts.geo_db = Some(PathBuf::from(v));
        }
        "mmdb-driver" => {
            let v = require_value(key, value)?;
            opts.mmdb_driver = Some(v.to_string());
        }
        "enrich-miss-default" => {
            let v = require_value(key, value)?;
            opts.enrich_miss_default = Some(v.to_string());
        }
        "enrich-show-unknown" => {
            let v = require_value(key, value)?;
            opts.enrich_show_unknown = match v {
                "on" | "true" | "1" => true,
                "off" | "false" | "0" => false,
                _ => {
                    return Err(OptionsError::InvalidValue {
                        name: "enrich-show-unknown".into(),
                        detail: v.into(),
                    });
                }
            };
        }
        "ede-show-no-ede" => {
            let v = require_value(key, value)?;
            opts.ede_show_no_ede = match v {
                "on" | "true" | "1" => true,
                "off" | "false" | "0" => false,
                _ => {
                    return Err(OptionsError::InvalidValue {
                        name: "ede-show-no-ede".into(),
                        detail: v.into(),
                    });
                }
            };
        }
        "enrich-cache" => {
            let v = require_value(key, value)?;
            opts.enrich_cache = match v {
                "on" | "true" | "1" => true,
                "off" | "false" | "0" => false,
                _ => {
                    return Err(OptionsError::InvalidValue {
                        name: key.into(),
                        detail: "expected on or off".into(),
                    });
                }
            };
        }
        "cidr-map" | "csv-map" => {
            let v = require_value(key, value)?;
            let (name, path) = v
                .split_once(':')
                .ok_or_else(|| OptionsError::InvalidValue {
                    name: key.into(),
                    detail: "expected name:path".into(),
                })?;
            if name.is_empty() || path.is_empty() {
                return Err(OptionsError::InvalidValue {
                    name: key.into(),
                    detail: "expected name:path".into(),
                });
            }
            let entry = (name.to_string(), PathBuf::from(path));
            if key == "cidr-map" {
                opts.cidr_maps.push(entry);
            } else {
                opts.csv_maps.push(entry);
            }
        }
        _ if filter_field_key(key) => {}
        _ if key.is_empty() && matches!(value, None | Some("") | Some("-")) => {
            opts.events = EventsMode::Stdout;
        }
        _ => return Err(OptionsError::Unknown(unknown_option_label(rest))),
    }
    if key == "window" && matches!(value, Some("all")) {
        let _ = from_file;
    }
    Ok(())
}

fn is_filter_token(rest: &str) -> bool {
    if is_flow_option_token(rest) {
        return false;
    }
    filter_field_key(filter_field_name_in_plus(rest))
}

/// `+no<x>` negates filter fields only; point flow toggles at their real spelling.
fn unknown_option_label(rest: &str) -> String {
    let hint = match rest.strip_prefix("no") {
        Some("pair" | "pairing") => Some("+pairing=off"),
        Some("defrag") => Some("+defrag=off"),
        _ => None,
    };
    match hint {
        Some(h) => format!("+{rest} (use {h})"),
        None => format!("+{rest}"),
    }
}

fn is_flow_option_token(rest: &str) -> bool {
    let (key, value) = split_key_value(rest);
    match key {
        "defrag" => matches!(value, Some("on" | "off")),
        "tcp" => matches!(value, Some("off" | "simple" | "full")),
        "pairing" => matches!(value, Some("on" | "off" | "true" | "false" | "0" | "1")),
        "pair-timeout" | "pair-max" | "dedup-window" | "flow-threads" | "workers" | "port"
        | "queue" | "mem" | "overload" | "exclude-iface" | "tui-hz" | "events-interval" => {
            value.is_some()
        }
        "promisc" | "no-tui" | "max-flow-threads" | "dedup" | "events" => true,
        "qr" => value.is_some_and(|v| parse_qr(v).is_ok()),
        _ => false,
    }
}

fn default_max_flow_threads() -> u32 {
    std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1)
        .max(1)
}

/// Field name for a `+` filter flag, matching `filter::flags` parsing (`!=`, comparisons, `=`).
pub(crate) fn filter_field_name_in_plus(rest: &str) -> &str {
    let body = if let Some(b) = rest.strip_prefix("no") {
        b
    } else {
        rest
    };
    if let Some((k, _)) = body.split_once("!=") {
        return k;
    }
    if let Some((k, _)) = body.split_once('>') {
        return k;
    }
    if let Some((k, _)) = body.split_once('<') {
        return k;
    }
    if let Some((k, _)) = body.split_once('=') {
        return k;
    }
    body
}

fn filter_field_key(key: &str) -> bool {
    if key.starts_with("client-group:") {
        return true;
    }
    matches!(
        key,
        "qname"
            | "qtype"
            | "rcode"
            | "opcode"
            | "qr"
            | "aa"
            | "tc"
            | "rd"
            | "ra"
            | "ad"
            | "cd"
            | "malformed"
            | "edns"
            | "edns-version"
            | "do"
            | "opt"
            | "edns-opt"
            | "ede"
            | "size"
            | "wire-len"
            | "latency"
            | "family"
            | "transport"
            | "udp"
            | "tcp"
            | "iface"
            | "vlan"
            | "client-asn"
            | "server-asn"
            | "client-country"
            | "server-country"
            | "client-city"
            | "server-city"
    )
}

fn parse_qr(s: &str) -> Result<QrSelection, OptionsError> {
    match s.to_ascii_lowercase().as_str() {
        "query" | "q" => Ok(QrSelection::Query),
        "response" | "r" => Ok(QrSelection::Response),
        "both" => Ok(QrSelection::Both),
        _ => Err(OptionsError::InvalidValue {
            name: "+qr".into(),
            detail: s.into(),
        }),
    }
}

fn split_csv(s: &str) -> Vec<String> {
    s.split(',')
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .collect()
}

fn parse_time_bound(s: &str) -> Result<f64, OptionsError> {
    s.parse::<f64>().map_err(|_| OptionsError::InvalidValue {
        name: "+start/+end".into(),
        detail: s.into(),
    })
}

/// Map Unicode dash/minus characters and underscores so view tokens match ASCII `client-asn` spellings.
fn normalize_view_token(part: &str) -> Cow<'_, str> {
    let needs_fold = part.contains('_')
        || part.chars().any(|c| {
            matches!(
                c,
                '\u{2010}' | '\u{2011}' | '\u{2012}' | '\u{2013}' | '\u{2014}' | '\u{2212}'
            )
        });
    if !needs_fold {
        return Cow::Borrowed(part);
    }
    let mut out = String::with_capacity(part.len());
    for ch in part.chars() {
        match ch {
            '\u{2010}' | '\u{2011}' | '\u{2012}' | '\u{2013}' | '\u{2014}' | '\u{2212}' => {
                out.push('-')
            }
            '_' => out.push('-'),
            c => out.push(c),
        }
    }
    Cow::Owned(out)
}

fn parse_view_list(s: &str) -> Result<Vec<ViewId>, OptionsError> {
    let mut out = Vec::new();
    for part in s.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let part = normalize_view_token(part);
        let id = match part.as_ref() {
            "src" | "sources" => ViewId::Sources,
            "dst" | "destinations" => ViewId::Destinations,
            "qtype" => ViewId::Qtype,
            "rcode" => ViewId::Rcode,
            "opcode" => ViewId::Opcode,
            "ede" => ViewId::Ede,
            "src-x-ede" | "src×ede" => ViewId::SrcXEde,
            "iface" | "interface" => ViewId::Interface,
            "vlan" => ViewId::Vlan,
            "transport" => ViewId::Transport,
            "latency-dst" | "latency-destinations" => ViewId::LatencyDst,
            "latency-src" | "latency-sources" => ViewId::LatencySrc,
            "latency-qtype" => ViewId::LatencyQtype,
            _ if part.chars().all(|c| c.is_ascii_digit()) => {
                let level: u8 = part.parse().map_err(|_| OptionsError::InvalidValue {
                    name: "views".into(),
                    detail: part.into(),
                })?;
                ViewId::QnameLevel(level)
            }
            _ if let Some(name) = part.strip_prefix("group:") => {
                if name.is_empty() {
                    return Err(OptionsError::InvalidValue {
                        name: "views".into(),
                        detail: part.into(),
                    });
                }
                ViewId::Group(name.to_string())
            }
            "client-asn" => ViewId::ClientAsn,
            "server-asn" => ViewId::ServerAsn,
            "client-country" => ViewId::ClientCountry,
            "server-country" => ViewId::ServerCountry,
            "client-city" => ViewId::ClientCity,
            "server-city" => ViewId::ServerCity,
            "latency-client-asn" => ViewId::LatencyClientAsn,
            "latency-server-asn" => ViewId::LatencyServerAsn,
            _ => {
                return Err(OptionsError::InvalidValue {
                    name: "views".into(),
                    detail: part.into(),
                });
            }
        };
        out.push(id);
    }
    if out.is_empty() {
        return Err(OptionsError::InvalidValue {
            name: "views".into(),
            detail: "empty list".into(),
        });
    }
    Ok(out)
}

fn split_key_value(rest: &str) -> (&str, Option<&str>) {
    if let Some((k, v)) = rest.split_once('=') {
        (k, Some(v))
    } else {
        (rest, None)
    }
}

fn parse_duration_positive(v: &str) -> Result<Duration, String> {
    let ms: u64 = if let Some(s) = v.strip_suffix("ms") {
        s.parse().map_err(|_| v.to_string())?
    } else if let Some(s) = v.strip_suffix('s') {
        s.parse::<u64>()
            .map_err(|_| v.to_string())?
            .saturating_mul(1000)
    } else {
        v.parse().map_err(|_| v.to_string())?
    };
    Ok(Duration::from_millis(ms))
}

fn require_value<'a>(key: &str, value: Option<&'a str>) -> Result<&'a str, OptionsError> {
    match value {
        Some("") | None => Err(OptionsError::MissingValue(format!("+{key}"))),
        Some(v) => Ok(v),
    }
}

pub fn next_pow2(n: u32) -> u32 {
    if n <= 1 {
        return 1;
    }
    1u32 << (32 - (n - 1).leading_zeros())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_plus_window_rejects_missing_value() {
        let err = FluxOptions::parse(&["+window=".into()]).unwrap_err();
        assert!(matches!(err, OptionsError::MissingValue(_)));
    }

    #[test]
    fn flow_buckets_rounds_to_power_of_two() {
        let o = FluxOptions {
            flow_buckets: 1000,
            ..FluxOptions::default()
        };
        let (actual, notice) = o.effective_flow_buckets();
        assert_eq!(actual, 1024);
        assert_eq!(notice, Some(1000));
    }

    #[test]
    fn views_parsing() {
        let o = FluxOptions::parse(&["+views=src,qtype,2".into()]).unwrap();
        assert_eq!(o.batch_views.len(), 3);
    }

    #[test]
    fn views_parse_enrichment_names() {
        let o = FluxOptions::parse(&[
            "+views=client-asn,server-country,group:offices,latency-server-asn".into(),
        ])
        .unwrap();
        assert_eq!(o.batch_views.len(), 4);
        assert!(matches!(o.batch_views[0], ViewId::ClientAsn));
        assert!(matches!(o.batch_views[1], ViewId::ServerCountry));
        assert!(matches!(o.batch_views[2], ViewId::Group(ref n) if n == "offices"));
        assert!(matches!(o.batch_views[3], ViewId::LatencyServerAsn));
    }

    #[test]
    fn views_normalize_unicode_hyphens_and_underscores() {
        let o = FluxOptions::parse(&["+views=client\u{2010}asn,client_asn".into()]).unwrap();
        assert_eq!(o.batch_views, vec![ViewId::ClientAsn, ViewId::ClientAsn]);
    }

    #[test]
    fn negated_qtype_filter_token() {
        let o = FluxOptions::parse(&["+qtype!=PTR".into(), "+views=qtype".into()]).unwrap();
        assert_eq!(o.filter_tokens, vec!["+qtype!=PTR".to_string()]);
    }

    #[test]
    fn filter_field_name_with_not_equal() {
        assert_eq!(filter_field_name_in_plus("qtype!=PTR"), "qtype");
    }

    #[test]
    fn filter_file_option_parses() {
        let o = FluxOptions::parse(&[
            "+filter-file=/tmp/flux-g2/leaks.yaml".into(),
            "+views=src".into(),
        ])
        .unwrap();
        assert_eq!(o.filter_files, vec!["/tmp/flux-g2/leaks.yaml".to_string()]);
        assert!(o.filter_tokens.is_empty());
    }

    #[test]
    fn watch_options_help_covers_setting_keys() {
        use crate::watch_options_help::{WATCH_OPTIONS_HELP, watch_setting_option_keys};
        for key in watch_setting_option_keys() {
            let needle = format!("+{key}");
            assert!(WATCH_OPTIONS_HELP.contains(&needle), "help missing +{key}");
        }
    }

    #[test]
    fn no_prefix_only_negates_filter_fields() {
        let o = FluxOptions::parse(&["+noedns".into(), "+nordd".into()]);
        assert!(o.is_err(), "+nordd is not a filter field");
        let o = FluxOptions::parse(&["+noedns".into(), "+nord".into(), "+notcp".into()]).unwrap();
        assert_eq!(o.filter_tokens, vec!["+noedns", "+nord", "+notcp"]);
        for (tok, hint) in [
            ("+nopair", "+pairing=off"),
            ("+nopairing", "+pairing=off"),
            ("+nodefrag", "+defrag=off"),
        ] {
            let err = FluxOptions::parse(&[tok.into()]).unwrap_err().to_string();
            assert!(err.contains(tok) && err.contains(hint), "{tok}: {err}");
        }
        let err = FluxOptions::parse(&["+nobogus".into()])
            .unwrap_err()
            .to_string();
        assert_eq!(err, "unknown option: +nobogus");
    }

    #[test]
    fn clap_flags_after_plus_options_hint() {
        let err = FluxOptions::parse(&["+no-tui".into(), "-i".into(), "lo".into()])
            .unwrap_err()
            .to_string();
        assert!(err.contains("before + options"), "{err}");
    }

    #[test]
    fn no_tui_flag_parses() {
        let o = FluxOptions::parse(&["+no-tui".into()]).unwrap();
        assert!(o.no_tui);
    }

    #[test]
    fn events_interval_parse() {
        let o = FluxOptions::parse(&["+events-interval=5s".into()]).unwrap();
        assert_eq!(o.events_interval, Some(Duration::from_secs(5)));
    }

    #[test]
    fn noevents_is_unknown_option() {
        let err = FluxOptions::parse(&["+noevents".into()]).unwrap_err();
        assert!(err.to_string().contains("+noevents"));
    }

    #[test]
    fn levels_is_unknown_option() {
        let err = FluxOptions::parse(&["+levels=3".into()]).unwrap_err();
        assert!(err.to_string().contains("+levels"));
    }

    #[test]
    fn qr_selection_not_treated_as_filter_token() {
        use crate::filter::QrSelection;
        let o = FluxOptions::parse(&[
            "+tcp=full".into(),
            "+qr=both".into(),
            "+views=transport".into(),
        ])
        .unwrap();
        assert_eq!(o.qr, Some(QrSelection::Both));
        assert!(o.filter_tokens.is_empty());
    }
}
