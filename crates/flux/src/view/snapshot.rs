use std::collections::HashMap;
use std::net::Ipv4Addr;

use dns_core::edns::ede_meaning;

use crate::enrich::EnrichmentMissCounts;
use crate::filter::{
    CompiledFilter, EvalContext, FilterPredicate, MatchStats, evaluate_predicate, record_matches_qr,
};
use crate::flow::LatencyKeyStats;
use crate::options::ViewId;
use crate::parse::ede_entries;
use crate::parse::{DnsName, ObservationRecord, TransportProto, qname_group_key};
use crate::window::TimeSlice;

pub type FastMap<K, V> = HashMap<K, V, ahash::RandomState>;

#[derive(Debug, Default, Clone)]
pub struct ViewCounts {
    pub sources: FastMap<String, u64>,
    pub destinations: FastMap<String, u64>,
    pub qtypes: FastMap<u16, u64>,
    pub rcodes: FastMap<u8, u64>,
    pub opcodes: FastMap<u8, u64>,
    pub qname_levels: FastMap<(u8, String), u64>,
    pub src_x_qname: FastMap<(u8, String, String), u64>,
    pub ede: FastMap<String, u64>,
    pub src_x_ede: FastMap<(String, String), u64>,
    pub interfaces: FastMap<String, u64>,
    pub vlans: FastMap<String, u64>,
    pub transports: FastMap<String, u64>,
    pub malformed: u64,
    pub responses_with_ede: u64,
    pub responses_total: u64,
    pub latency_dst: FastMap<String, LatencyKeyStats>,
    pub latency_src: FastMap<String, LatencyKeyStats>,
    pub latency_qtype: FastMap<String, LatencyKeyStats>,
    pub client_asn: FastMap<String, u64>,
    pub server_asn: FastMap<String, u64>,
    pub client_country: FastMap<String, u64>,
    pub server_country: FastMap<String, u64>,
    pub client_city: FastMap<String, u64>,
    pub server_city: FastMap<String, u64>,
    pub groups: FastMap<(String, String), u64>,
    pub latency_client_asn: FastMap<String, LatencyKeyStats>,
    pub latency_server_asn: FastMap<String, LatencyKeyStats>,
    pub enrichment_misses: EnrichmentMissCounts,
}

/// IP address bytes as a map key; formatted only when a slice's counts become `ViewCounts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct IpKey {
    len: u8,
    bytes: [u8; 16],
}

impl IpKey {
    fn new(bytes: [u8; 16], len: u8) -> Self {
        Self { len, bytes }
    }

    fn from_slice(ip: &[u8]) -> Self {
        let mut bytes = [0u8; 16];
        let len = ip.len().min(16);
        bytes[..len].copy_from_slice(&ip[..len]);
        Self {
            len: len as u8,
            bytes,
        }
    }

    fn label(&self) -> String {
        format_ip(&self.bytes[..self.len as usize])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum EdeKey {
    Meaning(u16),
    Extra(u16, String),
}

/// Per-slice counts keyed by compact, mostly `Copy` keys so that counting a message does not
/// allocate; converted to string-keyed [`ViewCounts`] once per distinct key per slice.
#[derive(Default)]
struct KeyedCounts {
    sources: FastMap<IpKey, u64>,
    destinations: FastMap<IpKey, u64>,
    qtypes: FastMap<u16, u64>,
    rcodes: FastMap<u8, u64>,
    opcodes: FastMap<u8, u64>,
    qname_levels: FastMap<(u8, DnsName), u64>,
    src_x_qname: FastMap<(u8, IpKey, DnsName), u64>,
    ede: FastMap<EdeKey, u64>,
    src_x_ede: FastMap<(IpKey, u16), u64>,
    interfaces: FastMap<crate::capture::IfaceName, u64>,
    vlans: FastMap<Option<u16>, u64>,
    transports: FastMap<TransportProto, u64>,
    malformed: u64,
    responses_with_ede: u64,
    responses_total: u64,
    latency_dst: FastMap<IpKey, LatencyKeyStats>,
    latency_src: FastMap<IpKey, LatencyKeyStats>,
    latency_qtype: FastMap<u16, LatencyKeyStats>,
    client_asn: FastMap<String, u64>,
    server_asn: FastMap<String, u64>,
    client_country: FastMap<String, u64>,
    server_country: FastMap<String, u64>,
    client_city: FastMap<String, u64>,
    server_city: FastMap<String, u64>,
    groups: FastMap<(String, String), u64>,
    latency_client_asn: FastMap<String, LatencyKeyStats>,
    latency_server_asn: FastMap<String, LatencyKeyStats>,
    enrichment_misses: EnrichmentMissCounts,
}

fn add_into<K: std::hash::Hash + Eq>(dst: &mut FastMap<K, u64>, key: K, n: u64) {
    *dst.entry(key).or_insert(0) += n;
}

fn enrich_string_dim(
    active: bool,
    resolved: (Option<String>, bool),
    counts: &mut FastMap<String, u64>,
    miss_counter: &mut u64,
) {
    if !active {
        return;
    }
    let (label, miss) = resolved;
    if miss {
        *miss_counter += 1;
    }
    if let Some(label) = label {
        add_into(counts, label, 1);
    }
}

fn add_latency_into(dst: &mut FastMap<String, LatencyKeyStats>, key: String, v: &LatencyKeyStats) {
    dst.entry(key).or_default().merge_add(v);
}

impl KeyedCounts {
    fn into_view_counts(self) -> ViewCounts {
        let mut v = ViewCounts {
            qtypes: self.qtypes,
            rcodes: self.rcodes,
            opcodes: self.opcodes,
            malformed: self.malformed,
            responses_with_ede: self.responses_with_ede,
            responses_total: self.responses_total,
            ..ViewCounts::default()
        };
        for (k, n) in self.sources {
            add_into(&mut v.sources, k.label(), n);
        }
        for (k, n) in self.destinations {
            add_into(&mut v.destinations, k.label(), n);
        }
        for ((level, name), n) in self.qname_levels {
            add_into(&mut v.qname_levels, (level, name.into()), n);
        }
        for ((level, src, name), n) in self.src_x_qname {
            add_into(&mut v.src_x_qname, (level, src.label(), name.into()), n);
        }
        for (k, n) in self.ede {
            let label = match k {
                EdeKey::Meaning(code) => format!("{code} {}", ede_meaning(code)),
                EdeKey::Extra(code, extra) => format!("{code} {extra}"),
            };
            add_into(&mut v.ede, label, n);
        }
        for ((src, code), n) in self.src_x_ede {
            add_into(&mut v.src_x_ede, (src.label(), format!("EDE {code}")), n);
        }
        for (k, n) in self.interfaces {
            add_into(&mut v.interfaces, k.to_string(), n);
        }
        for (k, n) in self.vlans {
            let label = k
                .map(|id| id.to_string())
                .unwrap_or_else(|| "untagged".into());
            add_into(&mut v.vlans, label, n);
        }
        for (k, n) in self.transports {
            add_into(&mut v.transports, transport_label(k).into(), n);
        }
        for (k, s) in &self.latency_dst {
            add_latency_into(&mut v.latency_dst, k.label(), s);
        }
        for (k, s) in &self.latency_src {
            add_latency_into(&mut v.latency_src, k.label(), s);
        }
        for (k, s) in &self.latency_qtype {
            add_latency_into(&mut v.latency_qtype, crate::qtype::qtype_label(*k), s);
        }
        v.client_asn = self.client_asn;
        v.server_asn = self.server_asn;
        v.client_country = self.client_country;
        v.server_country = self.server_country;
        v.client_city = self.client_city;
        v.server_city = self.server_city;
        v.groups = self.groups;
        v.latency_client_asn = self.latency_client_asn;
        v.latency_server_asn = self.latency_server_asn;
        v.enrichment_misses = self.enrichment_misses;
        v
    }
}

fn transport_label(t: TransportProto) -> &'static str {
    match t {
        TransportProto::Udp => "udp",
        TransportProto::Tcp => "tcp",
    }
}

impl ViewCounts {
    pub fn merge_add(&mut self, other: &ViewCounts) {
        merge_map(&mut self.sources, &other.sources);
        merge_map(&mut self.destinations, &other.destinations);
        merge_map(&mut self.qtypes, &other.qtypes);
        merge_map(&mut self.rcodes, &other.rcodes);
        merge_map(&mut self.opcodes, &other.opcodes);
        merge_map(&mut self.qname_levels, &other.qname_levels);
        merge_map(&mut self.src_x_qname, &other.src_x_qname);
        merge_map(&mut self.ede, &other.ede);
        merge_map(&mut self.src_x_ede, &other.src_x_ede);
        merge_map(&mut self.interfaces, &other.interfaces);
        merge_map(&mut self.vlans, &other.vlans);
        merge_map(&mut self.transports, &other.transports);
        self.malformed += other.malformed;
        self.responses_with_ede += other.responses_with_ede;
        self.responses_total += other.responses_total;
        merge_latency_map(&mut self.latency_dst, &other.latency_dst);
        merge_latency_map(&mut self.latency_src, &other.latency_src);
        merge_latency_map(&mut self.latency_qtype, &other.latency_qtype);
        merge_map(&mut self.client_asn, &other.client_asn);
        merge_map(&mut self.server_asn, &other.server_asn);
        merge_map(&mut self.client_country, &other.client_country);
        merge_map(&mut self.server_country, &other.server_country);
        merge_map(&mut self.client_city, &other.client_city);
        merge_map(&mut self.server_city, &other.server_city);
        merge_map(&mut self.groups, &other.groups);
        merge_latency_map(&mut self.latency_client_asn, &other.latency_client_asn);
        merge_latency_map(&mut self.latency_server_asn, &other.latency_server_asn);
        self.enrichment_misses.merge_add(&other.enrichment_misses);
    }

    pub fn merge_sub(&mut self, other: &ViewCounts) {
        sub_map(&mut self.sources, &other.sources);
        sub_map(&mut self.destinations, &other.destinations);
        sub_map(&mut self.qtypes, &other.qtypes);
        sub_map(&mut self.rcodes, &other.rcodes);
        sub_map(&mut self.opcodes, &other.opcodes);
        sub_map(&mut self.qname_levels, &other.qname_levels);
        sub_map(&mut self.src_x_qname, &other.src_x_qname);
        sub_map(&mut self.ede, &other.ede);
        sub_map(&mut self.src_x_ede, &other.src_x_ede);
        sub_map(&mut self.interfaces, &other.interfaces);
        sub_map(&mut self.vlans, &other.vlans);
        sub_map(&mut self.transports, &other.transports);
        self.malformed = self.malformed.saturating_sub(other.malformed);
        self.responses_with_ede = self
            .responses_with_ede
            .saturating_sub(other.responses_with_ede);
        self.responses_total = self.responses_total.saturating_sub(other.responses_total);
        sub_latency_map(&mut self.latency_dst, &other.latency_dst);
        sub_latency_map(&mut self.latency_src, &other.latency_src);
        sub_latency_map(&mut self.latency_qtype, &other.latency_qtype);
        sub_map(&mut self.client_asn, &other.client_asn);
        sub_map(&mut self.server_asn, &other.server_asn);
        sub_map(&mut self.client_country, &other.client_country);
        sub_map(&mut self.server_country, &other.server_country);
        sub_map(&mut self.client_city, &other.client_city);
        sub_map(&mut self.server_city, &other.server_city);
        sub_map(&mut self.groups, &other.groups);
        sub_latency_map(&mut self.latency_client_asn, &other.latency_client_asn);
        sub_latency_map(&mut self.latency_server_asn, &other.latency_server_asn);
        self.enrichment_misses.merge_sub(&other.enrichment_misses);
    }
}

fn merge_latency_map(
    dst: &mut FastMap<String, LatencyKeyStats>,
    src: &FastMap<String, LatencyKeyStats>,
) {
    for (k, v) in src {
        match dst.get_mut(k) {
            Some(e) => e.merge_add(v),
            None => {
                dst.insert(k.clone(), v.clone());
            }
        }
    }
}

fn sub_latency_map(
    dst: &mut FastMap<String, LatencyKeyStats>,
    src: &FastMap<String, LatencyKeyStats>,
) {
    for (k, v) in src {
        let Some(e) = dst.get_mut(k) else {
            continue;
        };
        e.merge_sub(v);
        if e.response_count == 0 && e.unanswered == 0 {
            dst.remove(k);
        }
    }
}

/// Clones a key only when it is new to `dst`.
fn merge_map<K: std::hash::Hash + Eq + Clone>(dst: &mut FastMap<K, u64>, src: &FastMap<K, u64>) {
    for (k, v) in src {
        match dst.get_mut(k) {
            Some(e) => *e += v,
            None => {
                dst.insert(k.clone(), *v);
            }
        }
    }
}

fn sub_map<K: std::hash::Hash + Eq + Clone>(dst: &mut FastMap<K, u64>, src: &FastMap<K, u64>) {
    for (k, v) in src {
        let Some(e) = dst.get_mut(k) else {
            continue;
        };
        *e = e.saturating_sub(*v);
        if *e == 0 {
            dst.remove(k);
        }
    }
}

pub fn build_counts(records: &[ObservationRecord], arena: &[u8]) -> ViewCounts {
    build_counts_filtered(
        records,
        arena,
        &CompiledFilter::default(),
        &EvalContext::default(),
    )
    .0
}

pub fn build_counts_from_slice(slice: &TimeSlice) -> ViewCounts {
    build_counts(&slice.records, &slice.arena)
}

pub fn build_counts_filtered(
    records: &[ObservationRecord],
    arena: &[u8],
    filter: &CompiledFilter,
    ctx: &EvalContext,
) -> (ViewCounts, MatchStats) {
    build_counts_filtered_with_qname(records, arena, filter, ctx, false)
}

pub fn build_counts_filtered_with_qname(
    records: &[ObservationRecord],
    arena: &[u8],
    filter: &CompiledFilter,
    ctx: &EvalContext,
    smart_qname: bool,
) -> (ViewCounts, MatchStats) {
    let mut c = KeyedCounts::default();
    let mut matched = 0u64;
    let mut total = 0u64;
    let qr = filter.header.qr;
    let unanswered_population = filter.selects_unanswered();
    for r in records {
        // Synthetic unanswered records describe a query that was already counted when it was
        // captured, so they feed the latency views' unanswered columns (regardless of the
        // query/response selection) and only count as rows when the filter asks for them.
        if r.unanswered {
            if !evaluate_predicate(&filter.root, r, arena, ctx) {
                continue;
            }
            accumulate_unanswered(&mut c, r);
            if unanswered_population && record_matches_qr(r, qr) {
                matched += 1;
                accumulate_record(&mut c, r, arena, ctx, false, smart_qname);
            }
            continue;
        }
        total += 1;
        if !record_matches_qr(r, qr) {
            continue;
        }
        if !filter.matches(r, arena, ctx) {
            continue;
        }
        matched += 1;
        accumulate_record(&mut c, r, arena, ctx, false, smart_qname);
    }
    (
        c.into_view_counts(),
        MatchStats {
            matched,
            total_observed: total,
        },
    )
}

pub fn build_counts_from_slices<'a>(
    slices: impl Iterator<Item = &'a TimeSlice>,
    filter: &CompiledFilter,
    ctx: &EvalContext,
) -> (ViewCounts, MatchStats) {
    build_counts_from_slices_with_qname(slices, filter, ctx, false)
}

pub fn build_counts_from_slices_with_qname<'a>(
    slices: impl Iterator<Item = &'a TimeSlice>,
    filter: &CompiledFilter,
    ctx: &EvalContext,
    smart_qname: bool,
) -> (ViewCounts, MatchStats) {
    let mut merged = ViewCounts::default();
    let mut stats = MatchStats::default();
    for slice in slices {
        let (partial, part_stats) = build_counts_filtered_with_qname(
            &slice.records,
            &slice.arena,
            filter,
            ctx,
            smart_qname,
        );
        merged.merge_add(&partial);
        stats.matched += part_stats.matched;
        stats.total_observed += part_stats.total_observed;
    }
    (merged, stats)
}

fn accumulate_record(
    c: &mut KeyedCounts,
    r: &ObservationRecord,
    arena: &[u8],
    ctx: &EvalContext,
    split_ede_extra: bool,
    smart_qname: bool,
) {
    if r.malformed {
        c.malformed += 1;
    }
    let src = IpKey::new(r.src_ip, r.src_len);
    let dst = IpKey::new(r.dst_ip, r.dst_len);
    add_into(&mut c.sources, src, 1);
    add_into(&mut c.destinations, dst, 1);
    add_into(&mut c.qtypes, r.qtype, 1);
    add_into(&mut c.rcodes, r.rcode, 1);
    add_into(&mut c.opcodes, r.opcode, 1);
    add_into(&mut c.interfaces, r.iface, 1);
    add_into(&mut c.vlans, r.vlan, 1);
    add_into(&mut c.transports, r.transport, 1);
    for level in 1..=9u8 {
        let label = qname_group_key(&r.qname, level, smart_qname);
        if !label.is_empty() {
            add_into(&mut c.qname_levels, (level, label.clone()), 1);
            add_into(&mut c.src_x_qname, (level, src, label), 1);
        }
    }
    if r.qr && r.paired && r.latency_ms > 0 {
        let responder = IpKey::from_slice(r.responder_ip());
        let initiator = IpKey::from_slice(r.initiator_ip());
        for e in [
            c.latency_dst.entry(responder).or_default(),
            c.latency_src.entry(initiator).or_default(),
            c.latency_qtype.entry(r.qtype).or_default(),
        ] {
            e.hist.record(r.latency_ms);
            e.response_count += 1;
        }
        if let Some(hub) = ctx.enrich.as_deref() {
            let needs = ctx.enrich_needs;
            if needs.client_asn {
                let (label, miss) = hub.resolve_asn_label(r.initiator_ip());
                if miss {
                    c.enrichment_misses.client_asn += 1;
                }
                if let Some(label) = label {
                    let entry = c.latency_client_asn.entry(label).or_default();
                    entry.hist.record(r.latency_ms);
                    entry.response_count += 1;
                }
            }
            if needs.server_asn {
                let (label, miss) = hub.resolve_asn_label(r.responder_ip());
                if miss {
                    c.enrichment_misses.server_asn += 1;
                }
                if let Some(label) = label {
                    let entry = c.latency_server_asn.entry(label).or_default();
                    entry.hist.record(r.latency_ms);
                    entry.response_count += 1;
                }
            }
        }
    }
    if let Some(hub) = ctx.enrich.as_deref() {
        let needs = ctx.enrich_needs;
        enrich_string_dim(
            needs.client_asn,
            hub.resolve_asn_label(r.initiator_ip()),
            &mut c.client_asn,
            &mut c.enrichment_misses.client_asn,
        );
        enrich_string_dim(
            needs.server_asn,
            hub.resolve_asn_label(r.responder_ip()),
            &mut c.server_asn,
            &mut c.enrichment_misses.server_asn,
        );
        enrich_string_dim(
            needs.client_country,
            hub.resolve_country_label(r.initiator_ip()),
            &mut c.client_country,
            &mut c.enrichment_misses.client_country,
        );
        enrich_string_dim(
            needs.server_country,
            hub.resolve_country_label(r.responder_ip()),
            &mut c.server_country,
            &mut c.enrichment_misses.server_country,
        );
        enrich_string_dim(
            needs.client_city,
            hub.resolve_city_label(r.initiator_ip()),
            &mut c.client_city,
            &mut c.enrichment_misses.client_city,
        );
        enrich_string_dim(
            needs.server_city,
            hub.resolve_city_label(r.responder_ip()),
            &mut c.server_city,
            &mut c.enrichment_misses.server_city,
        );
        for map_name in hub.cidr_map_names() {
            let label = hub.classify_client_group(map_name, r);
            add_into(&mut c.groups, (map_name.to_string(), label), 1);
        }
    }
    if r.qr {
        c.responses_total += 1;
        let blob = r.ede_blob(arena);
        let mut saw_ede_code = false;
        if !blob.is_empty() {
            let mut seen_codes = std::collections::HashSet::new();
            for (code, extra) in ede_entries(blob) {
                if !seen_codes.insert(code) {
                    continue;
                }
                saw_ede_code = true;
                let key = if split_ede_extra && !extra.is_empty() {
                    EdeKey::Extra(code, extra)
                } else {
                    EdeKey::Meaning(code)
                };
                add_into(&mut c.ede, key, 1);
                add_into(&mut c.src_x_ede, (src, code), 1);
            }
        }
        if saw_ede_code {
            c.responses_with_ede += 1;
        }
    }
}

fn accumulate_unanswered(c: &mut KeyedCounts, r: &ObservationRecord) {
    c.latency_dst
        .entry(IpKey::from_slice(r.responder_ip()))
        .or_default()
        .unanswered += 1;
    c.latency_src
        .entry(IpKey::from_slice(r.initiator_ip()))
        .or_default()
        .unanswered += 1;
    c.latency_qtype.entry(r.qtype).or_default().unanswered += 1;
}

fn string_map_rows(
    map: &FastMap<String, u64>,
    miss: u64,
    show_unknown: bool,
) -> Vec<(String, u64)> {
    let mut rows: Vec<_> = map.iter().map(|(k, v)| (k.clone(), *v)).collect();
    if show_unknown && miss > 0 {
        rows.push((crate::enrich::needs::ENRICH_UNKNOWN_LABEL.into(), miss));
    }
    rows
}

pub fn rows_for_view(
    counts: &ViewCounts,
    view: &ViewId,
    show_no_ede: bool,
    show_enrich_unknown: bool,
) -> Vec<(String, u64)> {
    match view {
        ViewId::Sources => counts
            .sources
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect(),
        ViewId::Destinations => counts
            .destinations
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect(),
        ViewId::Qtype => counts
            .qtypes
            .iter()
            .map(|(k, v)| (crate::qtype::qtype_label(*k), *v))
            .collect(),
        ViewId::Rcode => counts
            .rcodes
            .iter()
            .map(|(k, v)| (crate::rcode::rcode_label(*k), *v))
            .collect(),
        ViewId::Opcode => counts
            .opcodes
            .iter()
            .map(|(k, v)| (crate::opcode::opcode_label(*k), *v))
            .collect(),
        ViewId::QnameLevel(level) => counts
            .qname_levels
            .iter()
            .filter(|((l, _), _)| l == level)
            .map(|((_, name), v)| (name.clone(), *v))
            .collect(),
        ViewId::SrcXQname(level) => counts
            .src_x_qname
            .iter()
            .filter(|((l, _, _), _)| l == level)
            .map(|((_, src, lbl), v)| (format!("{src} × {lbl}"), *v))
            .collect(),
        ViewId::Ede => {
            let mut rows: Vec<_> = counts.ede.iter().map(|(k, v)| (k.clone(), *v)).collect();
            if show_no_ede && counts.responses_total > counts.responses_with_ede {
                rows.push((
                    "no EDE".into(),
                    counts.responses_total - counts.responses_with_ede,
                ));
            }
            rows
        }
        ViewId::SrcXEde => counts
            .src_x_ede
            .iter()
            .map(|(k, v)| (format!("{} × {}", k.0, k.1), *v))
            .collect(),
        ViewId::Interface => counts
            .interfaces
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect(),
        ViewId::Vlan => counts.vlans.iter().map(|(k, v)| (k.clone(), *v)).collect(),
        ViewId::Transport => counts
            .transports
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect(),
        ViewId::LatencyDst | ViewId::LatencySrc | ViewId::LatencyQtype => Vec::new(),
        ViewId::ClientAsn => string_map_rows(
            &counts.client_asn,
            counts.enrichment_misses.client_asn,
            show_enrich_unknown,
        ),
        ViewId::ServerAsn => string_map_rows(
            &counts.server_asn,
            counts.enrichment_misses.server_asn,
            show_enrich_unknown,
        ),
        ViewId::ClientCountry => string_map_rows(
            &counts.client_country,
            counts.enrichment_misses.client_country,
            show_enrich_unknown,
        ),
        ViewId::ServerCountry => string_map_rows(
            &counts.server_country,
            counts.enrichment_misses.server_country,
            show_enrich_unknown,
        ),
        ViewId::ClientCity => string_map_rows(
            &counts.client_city,
            counts.enrichment_misses.client_city,
            show_enrich_unknown,
        ),
        ViewId::ServerCity => string_map_rows(
            &counts.server_city,
            counts.enrichment_misses.server_city,
            show_enrich_unknown,
        ),
        ViewId::Group(map_name) => counts
            .groups
            .iter()
            .filter(|((name, _), _)| name == map_name)
            .map(|((_, label), v)| (label.clone(), *v))
            .collect(),
        ViewId::LatencyClientAsn | ViewId::LatencyServerAsn => Vec::new(),
    }
}

pub fn counts_for_view(
    counts: &ViewCounts,
    view: &ViewId,
    key_cap: usize,
    show_no_ede: bool,
) -> Vec<(String, u64)> {
    let mut rows = rows_for_view(counts, view, show_no_ede, false);
    rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    apply_key_cap(&mut rows, key_cap);
    rows
}

pub fn apply_key_cap(rows: &mut Vec<(String, u64)>, key_cap: usize) {
    if key_cap == 0 || rows.len() <= key_cap {
        return;
    }
    let other: u64 = rows.iter().skip(key_cap).map(|(_, c)| c).sum();
    rows.truncate(key_cap);
    rows.push(("other (cap reached)".into(), other));
}

fn format_ip(ip: &[u8]) -> String {
    match ip.len() {
        4 => Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]).to_string(),
        16 => {
            let chunks: Vec<_> = ip
                .chunks(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            if chunks.len() == 8 {
                std::net::Ipv6Addr::from(<[u16; 8]>::try_from(chunks.as_slice()).unwrap())
                    .to_string()
            } else {
                hex::const_encode(ip)
            }
        }
        _ => hex::const_encode(ip),
    }
}

mod hex {
    pub fn const_encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter::{Predicate, QrSelection, build_compiled};
    use crate::options::{AddressFamily, ViewId};
    use crate::parse::{DnsFlags, EdnsSummary, ObservationRecord, QnameHash, TransportProto};

    fn sample_response() -> ObservationRecord {
        ObservationRecord {
            slice_sec: 1,
            iface: "eth0".into(),
            vlan: None,
            family: AddressFamily::V4,
            transport: TransportProto::Udp,
            src_ip: [192, 0, 2, 53, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            src_len: 4,
            dst_ip: [192, 0, 2, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            dst_len: 4,
            src_port: 53,
            dst_port: 12345,
            wire_len: 100,
            malformed: false,
            id: 1,
            qr: true,
            opcode: 0,
            rcode: 0,
            flags: DnsFlags::default(),
            qdcount: 1,
            ancount: 1,
            nscount: 0,
            arcount: 0,
            qname: "example.com.".into(),
            qname_hash: QnameHash(1),
            qtype: 1,
            qclass: 1,
            edns: EdnsSummary::default(),
            ede_off: 0,
            ede_len: 0,
            latency_ms: 0,
            fragment_count: 1,
            segment_count: 1,
            ip_fragmented: false,
            unanswered: false,
            tc_retry: false,
            paired: false,
            initiator_is_src: false,
        }
    }

    #[test]
    fn build_counts_tracks_responses_without_ede() {
        let filter = build_compiled(Predicate::True, "", QrSelection::Response);
        let (counts, stats) = build_counts_filtered(
            &[sample_response()],
            &[],
            &filter,
            &EvalContext::default(),
        );
        assert_eq!(stats.matched, 1);
        assert_eq!(counts.responses_total, 1);
        assert_eq!(counts.responses_with_ede, 0);
        let rows = rows_for_view(&counts, &ViewId::Ede, true, false);
        assert_eq!(
            rows.iter().find(|(k, _)| k == "no EDE").map(|(_, n)| *n),
            Some(1)
        );
    }

    #[test]
    fn ede_view_no_ede_row_when_enabled() {
        let c = ViewCounts {
            responses_total: 10,
            responses_with_ede: 3,
            ..ViewCounts::default()
        };
        let off = rows_for_view(&c, &ViewId::Ede, false, false);
        assert!(off.iter().all(|(k, _)| k != "no EDE"));
        let on = rows_for_view(&c, &ViewId::Ede, true, false);
        assert_eq!(
            on.iter().find(|(k, _)| k == "no EDE").map(|(_, n)| *n),
            Some(7)
        );
    }
}
