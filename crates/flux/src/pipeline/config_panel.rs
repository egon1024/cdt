//! Live TUI panel: effective `flux watch` configuration (not session counters).

use super::live_ingest::LivePipeline;
use crate::capture::ListenerSpec;
use crate::filter::QrSelection;
use crate::options::{AddressFamily, EventsMode, FluxOptions, WindowMode};

pub fn format_config_lines(
    options: &FluxOptions,
    listeners: &[ListenerSpec],
    attached_iface: &str,
    fanout_group: Option<u32>,
    effective_window_secs: Option<u64>,
    effective_qr: QrSelection,
    pipeline: &LivePipeline,
) -> Vec<String> {
    let mut out = vec!["== Interfaces ==".into()];
    if listeners.is_empty() {
        out.push("  no listener specs".into());
    } else {
        for spec in listeners {
            let threads = if spec.capture_threads > 1 {
                format!(" ({} capture threads)", spec.capture_threads)
            } else {
                String::new()
            };
            let attach = if spec.iface == attached_iface {
                "  ← attached"
            } else {
                ""
            };
            out.push(format!("  {}{}{attach}", spec.iface, threads));
        }
    }

    out.push(String::new());
    out.push("== Capture ==".into());
    out.push(format!("  promisc {}", on_off(options.promisc)));
    if let Some(g) = fanout_group {
        out.push(format!("  PACKET_FANOUT group {g}"));
    }
    out.push(format!("  address family {}", family_label(options.family)));
    if !options.exclude_iface.is_empty() {
        out.push(format!(
            "  exclude-iface {}",
            options.exclude_iface.join(", ")
        ));
    }

    out.push(String::new());
    out.push("== Window & time ==".into());
    out.push(format!(
        "  window {}",
        window_label(&options.window, effective_window_secs)
    ));
    out.push(format!(
        "  late grace {} ms · policy {:?}",
        options.late_grace.as_millis(),
        options.late_policy
    ));
    if options.start_bound.is_some() || options.end_bound.is_some() {
        out.push(format!(
            "  bounds start={:?} end={:?}",
            options.start_bound, options.end_bound
        ));
    }

    out.push(String::new());
    out.push("== Scaling ==".into());
    let (buckets, bucket_note) = options.effective_flow_buckets();
    out.push(format!(
        "  flow threads {} (max {})",
        options.effective_flow_threads(),
        options.max_flow_threads
    ));
    out.push(format!(
        "  flow buckets {buckets}{}",
        bucket_note
            .map(|r| format!(" (requested {r}, rounded)"))
            .unwrap_or_default()
    ));
    out.push(format!(
        "  parse workers {} · queue {:?}",
        pipeline.worker_count(),
        options.queue_policy
    ));
    out.push(format!(
        "  mem limit {} bytes",
        options.memory_limit_bytes()
    ));
    out.push(format!("  overload policy {:?}", options.overload_policy));

    out.push(String::new());
    out.push("== DNS path ==".into());
    out.push(format!("  dns ports {:?}", options.dns_ports));
    out.push(format!(
        "  defrag {:?} (max dg {} frags {} timeout {}s)",
        options.defrag,
        options.defrag_max_datagrams,
        options.defrag_max_fragments,
        options.defrag_timeout.as_secs()
    ));
    out.push(format!(
        "  tcp {:?} (conns {} buf {} idle {}s)",
        options.tcp,
        options.tcp_max_connections,
        options.tcp_max_buffer,
        options.tcp_idle_timeout.as_secs()
    ));
    out.push(format!(
        "  pairing {} timeout {}s max {}",
        on_off(options.pairing),
        options.pair_timeout.as_secs(),
        options.pair_max
    ));
    out.push(format!(
        "  dedup {} window {} ms",
        on_off(options.dedup),
        options.dedup_window.as_millis()
    ));

    out.push(String::new());
    out.push("== Filters (CLI) ==".into());
    let qr_note = match (options.qr, effective_qr) {
        (Some(_), _) => "",
        (None, QrSelection::Query) => " (default)",
        (None, _) => " (automatic)",
    };
    out.push(format!("  qr {}{qr_note}", effective_qr.as_str()));
    push_token_list(&mut out, "initiator", &options.initiator);
    push_token_list(&mut out, "responder", &options.responder);
    push_token_list(&mut out, "src", &options.src);
    push_token_list(&mut out, "dst", &options.dst);
    if !options.filter_tokens.is_empty() {
        out.push(format!("  filters {}", options.filter_tokens.join(" ")));
    } else if options.preset.is_none() && options.saved_filter.is_none() {
        out.push("  filters none".into());
    }
    if let Some(p) = &options.preset {
        out.push(format!("  preset {p}"));
    }
    if let Some(p) = &options.saved_filter {
        out.push(format!("  saved-filter {p}"));
    }
    for path in &options.filter_files {
        out.push(format!("  filter-file {path}"));
    }

    let mut enrich_lines = Vec::new();
    if let Some(p) = &options.asn_db {
        enrich_lines.push(format!("  asn-db {}", p.display()));
    }
    if let Some(p) = &options.geo_db {
        enrich_lines.push(format!("  geo-db {}", p.display()));
    }
    if let Some(label) = options.enrich_miss_default.as_deref() {
        enrich_lines.push(format!("  enrich-miss-default {label}"));
    }
    if !enrich_lines.is_empty() {
        out.push(String::new());
        out.push("== Enrichment databases ==".into());
        out.extend(enrich_lines);
    }

    out.push(String::new());
    out.push("== Display ==".into());
    out.push(format!(
        "  enrich-show-unknown {} (TUI U toggles with ede-show-no-ede)",
        on_off(options.enrich_show_unknown)
    ));
    out.push(format!(
        "  ede-show-no-ede {}",
        on_off(options.ede_show_no_ede)
    ));
    out.push(format!("  tui refresh {} Hz", options.tui_hz));
    out.push(format!("  batch table limit {}", options.batch_limit));
    out.push(format!("  key cap {}", options.key_cap));
    out.push(format!("  events {:?}", events_label(&options.events)));

    out
}

fn on_off(v: bool) -> &'static str {
    if v { "on" } else { "off" }
}

fn family_label(f: AddressFamily) -> &'static str {
    match f {
        AddressFamily::Auto => "auto",
        AddressFamily::V4 => "ipv4",
        AddressFamily::V6 => "ipv6",
        AddressFamily::Both => "both",
    }
}

fn window_label(window: &WindowMode, effective_secs: Option<u64>) -> String {
    match window {
        WindowMode::All => "all".into(),
        WindowMode::Seconds(configured) => {
            if let Some(eff) = effective_secs {
                if eff != *configured {
                    return format!("{eff}s effective of {configured}s");
                }
            }
            format!("{configured}s")
        }
    }
}

fn events_label(mode: &EventsMode) -> String {
    match mode {
        EventsMode::Off => "off".into(),
        EventsMode::Stdout => "stdout".into(),
        EventsMode::File(p) => format!("file {p}"),
    }
}

fn push_token_list(out: &mut Vec<String>, name: &str, items: &[String]) {
    if !items.is_empty() {
        out.push(format!("  {name} {}", items.join(" ")));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_attached_listener() {
        let options = FluxOptions::default();
        let listeners = vec![ListenerSpec {
            iface: "br0".into(),
            capture_threads: 2,
        }];
        let pipeline = LivePipeline::new(&options, Default::default(), &listeners);
        let lines = format_config_lines(
            &options,
            &listeners,
            "br0",
            Some(1),
            None,
            QrSelection::Query,
            &pipeline,
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("br0") && l.contains("attached"))
        );
        let capture_idx = lines
            .iter()
            .position(|l| l == "== Capture ==")
            .expect("capture section");
        let iface_idx = lines
            .iter()
            .position(|l| l == "== Interfaces ==")
            .expect("interfaces section");
        assert!(iface_idx < capture_idx);
        assert!(lines.iter().any(|l| l.contains("flow threads")));
    }

    #[test]
    fn omits_enrichment_section_when_no_databases() {
        let options = FluxOptions::default();
        let pipeline = LivePipeline::new(&options, Default::default(), &[]);
        let lines = format_config_lines(
            &options,
            &[],
            "lo",
            None,
            None,
            QrSelection::Query,
            &pipeline,
        );
        assert!(
            !lines
                .iter()
                .any(|l| l.contains("Enrichment databases") || l.contains("asn-db")),
            "{lines:?}"
        );
    }

    #[test]
    fn lists_only_configured_enrichment_paths() {
        let options = FluxOptions {
            asn_db: Some(std::path::PathBuf::from("/tmp/asn.mmdb")),
            ..Default::default()
        };
        let pipeline = LivePipeline::new(&options, Default::default(), &[]);
        let lines = format_config_lines(
            &options,
            &[],
            "lo",
            None,
            None,
            QrSelection::Query,
            &pipeline,
        );
        assert!(lines.iter().any(|l| l.contains("asn-db /tmp/asn.mmdb")));
        assert!(!lines.iter().any(|l| l.contains("geo-db")));
    }
}

#[cfg(test)]
mod effective_qr_tests {
    use super::*;
    use crate::filter::{EvalContext, FilterPredicate, NoopResolver};
    use crate::options::ViewId;
    use crate::parse::{DnsName, ObservationRecord, QnameHash, TransportProto};

    fn sample_record(qr: bool) -> ObservationRecord {
        ObservationRecord {
            slice_sec: 0,
            iface: crate::capture::IfaceName::new("eth0"),
            vlan: None,
            family: AddressFamily::V4,
            transport: TransportProto::Udp,
            src_ip: [0; 16],
            src_len: 4,
            dst_ip: [0; 16],
            dst_len: 4,
            src_port: 53000,
            dst_port: 53,
            wire_len: 64,
            malformed: false,
            id: 1,
            qr,
            opcode: 0,
            rcode: 0,
            flags: Default::default(),
            qdcount: 1,
            ancount: 0,
            nscount: 0,
            arcount: 0,
            qname: DnsName::from_display(&"example.com"),
            qname_hash: QnameHash(1),
            qtype: 1,
            qclass: 1,
            edns: Default::default(),
            ede_off: 0,
            ede_len: 0,
            latency_ms: 0,
            fragment_count: 1,
            segment_count: 1,
            ip_fragmented: false,
            unanswered: false,
            tc_retry: false,
            paired: false,
            initiator_is_src: true,
        }
    }

    #[test]
    fn config_reports_compiled_selection_and_matches_filter() {
        for automatic in [false, true] {
            for requested in [
                None,
                Some(QrSelection::Query),
                Some(QrSelection::Response),
                Some(QrSelection::Both),
            ] {
                let options = FluxOptions {
                    qr: requested,
                    batch_views: if automatic {
                        vec![ViewId::Ede]
                    } else {
                        vec![ViewId::Sources]
                    },
                    ..Default::default()
                };
                let filter = options.compile_filter(&NoopResolver).expect("compile");
                let expected = requested.unwrap_or(if automatic {
                    QrSelection::Response
                } else {
                    QrSelection::Query
                });
                assert_eq!(filter.header.qr, expected);
                let pipeline = LivePipeline::new(&options, Default::default(), &[]);
                let lines = format_config_lines(
                    &options,
                    &[],
                    "lo",
                    None,
                    None,
                    filter.header.qr,
                    &pipeline,
                );
                let note = match requested {
                    Some(_) => "",
                    None if automatic => " (automatic)",
                    None => " (default)",
                };
                let qr_line = format!("  qr {}{note}", expected.as_str());
                assert!(lines.contains(&qr_line), "{lines:?}");
                for response in [false, true] {
                    let matches =
                        filter.matches(&sample_record(response), &[], &EvalContext::default());
                    assert_eq!(
                        matches,
                        match expected {
                            QrSelection::Query => !response,
                            QrSelection::Response => response,
                            QrSelection::Both => true,
                        }
                    );
                }
            }
        }
    }
}
