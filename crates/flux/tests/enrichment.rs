use std::net::Ipv4Addr;

use dns_enrichment_cache::SqliteEnrichmentCache;
use flux::filter::{CompiledFilter, EvalContext, NoopResolver, evaluate_predicate};
use flux::options::{FluxOptions, ViewId};
use flux::parse::{DnsName, ObservationRecord, QnameHash, TransportProto};
use flux::view::{build_counts_filtered, rows_for_view};
use ipnet::IpNet;
use mmdb_writer::{Value, Writer};
use tempfile::TempDir;

fn write_test_asn_mmdb(path: &std::path::Path, ip: Ipv4Addr, asn: u32, org: &str) {
    let mut writer = Writer::new("Test-ASN");
    let net: IpNet = format!("{ip}/32").parse().expect("net");
    writer
        .insert_value(
            net,
            Value::map([
                ("autonomous_system_number", Value::from(asn)),
                ("autonomous_system_organization", Value::from(org)),
            ]),
        )
        .expect("insert");
    std::fs::write(path, writer.to_bytes().expect("bytes")).expect("write");
}

fn write_test_city_mmdb(path: &std::path::Path, ip: Ipv4Addr, country: &str, city: &str) {
    let mut writer = Writer::new("Test-City");
    let net: IpNet = format!("{ip}/32").parse().expect("net");
    writer
        .insert_value(
            net,
            Value::map([
                ("country", Value::map([("iso_code", Value::from(country))])),
                (
                    "city",
                    Value::map([("names", Value::map([("en", Value::from(city))]))]),
                ),
            ]),
        )
        .expect("insert");
    std::fs::write(path, writer.to_bytes().expect("bytes")).expect("write");
}

fn sample_record(initiator_octets: [u8; 4], responder_octets: [u8; 4]) -> ObservationRecord {
    ObservationRecord {
        slice_sec: 0,
        iface: flux::capture::IfaceName::new("eth0"),
        vlan: None,
        family: flux::options::AddressFamily::V4,
        transport: TransportProto::Udp,
        src_ip: {
            let mut b = [0u8; 16];
            b[..4].copy_from_slice(&initiator_octets);
            b
        },
        src_len: 4,
        dst_ip: {
            let mut b = [0u8; 16];
            b[..4].copy_from_slice(&responder_octets);
            b
        },
        dst_len: 4,
        src_port: 53000,
        dst_port: 53,
        wire_len: 64,
        malformed: false,
        id: 1,
        qr: false,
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
fn reload_notice_deduped_when_asn_and_geo_share_path() {
    use flux::enrich::EnrichHub;
    use std::time::Duration;

    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("shared.mmdb");
    let ip = Ipv4Addr::new(203, 0, 113, 9);
    write_test_asn_mmdb(&path, ip, 64_500, "shared");
    let hub = EnrichHub::build(
        Some(path.clone()),
        Some(path.clone()),
        Vec::new(),
        Vec::new(),
        false,
        None,
        None,
    )
    .expect("hub");
    let _ = hub.resolve_asn_label(&ip.octets());
    // Warm geo slot (same path) so both readers reload on replace.
    let _ = hub.poll_reload_notices();
    std::thread::sleep(Duration::from_secs(1));
    write_test_asn_mmdb(&path, ip, 64_501, "shared-v2");
    let msgs = hub.poll_reload_notices();
    assert_eq!(msgs.len(), 1, "msgs: {msgs:?}");
    assert!(
        msgs[0].contains("asn+geo"),
        "expected combined slots in {:?}",
        msgs[0]
    );
    hub.shutdown();
}

#[test]
fn mmdb_reload_emits_notice_after_file_replace() {
    use flux::enrich::EnrichHub;
    use flux::pipeline::SessionNotices;
    use std::time::Duration;

    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("asn.mmdb");
    let ip = Ipv4Addr::new(203, 0, 113, 1);
    write_test_asn_mmdb(&path, ip, 64_500, "v1");
    let hub = EnrichHub::build(
        Some(path.clone()),
        None,
        Vec::new(),
        Vec::new(),
        false,
        None,
        None,
    )
    .expect("hub");
    let _ = hub.resolve_asn_label(&ip.octets());
    assert!(hub.poll_reload_notices().is_empty());
    // mtime comparison uses filesystem precision (often one second).
    std::thread::sleep(Duration::from_secs(1));
    write_test_asn_mmdb(&path, ip, 64_501, "v2");
    let msgs = hub.poll_reload_notices();
    assert_eq!(msgs.len(), 1, "msgs: {msgs:?}");
    assert!(msgs[0].contains("reloaded asn"));
    std::thread::sleep(Duration::from_secs(1));
    write_test_asn_mmdb(&path, ip, 64_502, "v3");
    let msgs2 = hub.poll_reload_notices();
    assert_eq!(msgs2.len(), 1);
    let mut notices = SessionNotices::new();
    for line in msgs2 {
        notices.push_line(line);
    }
    assert!(
        notices
            .modal_lines()
            .iter()
            .any(|l| l.contains("reloaded asn"))
    );
    hub.shutdown();
}

#[test]
fn client_asn_view_and_server_country_filter() {
    let dir = TempDir::new().expect("tempdir");
    let asn_path = dir.path().join("asn.mmdb");
    let geo_path = dir.path().join("geo.mmdb");
    let client = Ipv4Addr::new(203, 0, 113, 10);
    let server = Ipv4Addr::new(198, 51, 100, 20);
    write_test_asn_mmdb(&asn_path, client, 64_496, "Test ASN");
    write_test_city_mmdb(&geo_path, server, "DE", "Berlin");

    let hub = flux::enrich::EnrichHub::build(
        Some(asn_path),
        Some(geo_path.clone()),
        Vec::new(),
        Vec::new(),
        false,
        None,
        None,
    )
    .expect("hub");
    let mut ctx = EvalContext {
        enrich: Some(hub.clone()),
        ..EvalContext::default()
    };
    ctx.enrich_needs.client_asn = true;
    let rec = sample_record(client.octets(), server.octets());
    let filter = CompiledFilter::default();
    let (counts, _) = build_counts_filtered(std::slice::from_ref(&rec), &[], &filter, &ctx);
    let rows = rows_for_view(&counts, &ViewId::ClientAsn, false, false);
    assert!(rows.iter().any(|(k, _)| k.contains("64496")));

    let opts = FluxOptions::parse(&[
        format!("+geo-db={}", geo_path.display()),
        "+server-country!=US".into(),
    ])
    .expect("opts");
    let compiled = opts.compile_filter(&NoopResolver).expect("filter");
    let ctx = opts.build_eval_context(&NoopResolver, Some(hub.clone()));
    assert!(evaluate_predicate(&compiled.root, &rec, &[], &ctx));
    hub.shutdown();
}

#[test]
fn ipinfo_lite_combined_asn_and_country() {
    let dir = TempDir::new().expect("tempdir");
    let lite_path = dir.path().join("ipinfo_lite.mmdb");
    let client = Ipv4Addr::new(203, 0, 113, 77);
    let server = Ipv4Addr::new(198, 51, 100, 88);
    let mut writer = Writer::new("IPinfo Lite");
    for (ip, asn, name, cc) in [
        (client, "AS15169", "Google", "us"),
        (server, "AS3320", "DTAG", "de"),
    ] {
        let net: IpNet = format!("{ip}/32").parse().expect("net");
        writer
            .insert_value(
                net,
                Value::map([
                    ("asn", Value::from(asn)),
                    ("as_name", Value::from(name)),
                    ("country_code", Value::from(cc)),
                ]),
            )
            .expect("insert");
    }
    std::fs::write(&lite_path, writer.to_bytes().expect("bytes")).expect("write");

    let hub = flux::enrich::EnrichHub::build(
        Some(lite_path.clone()),
        Some(lite_path),
        Vec::new(),
        Vec::new(),
        false,
        None,
        None,
    )
    .expect("hub");
    let mut ctx = EvalContext {
        enrich: Some(hub.clone()),
        ..EvalContext::default()
    };
    ctx.enrich_needs.client_asn = true;
    ctx.enrich_needs.server_country = true;
    let rec = sample_record(client.octets(), server.octets());
    let filter = CompiledFilter::default();
    let (counts, _) = build_counts_filtered(std::slice::from_ref(&rec), &[], &filter, &ctx);
    let asn_rows = rows_for_view(&counts, &ViewId::ClientAsn, false, false);
    assert!(asn_rows.iter().any(|(k, _)| k.contains("15169")));
    let country_rows = rows_for_view(&counts, &ViewId::ServerCountry, false, false);
    assert!(country_rows.iter().any(|(k, _)| k.contains("DE")));
    hub.shutdown();
}

#[test]
fn enrich_miss_default_buckets_unknown_asn() {
    let dir = TempDir::new().expect("tempdir");
    let asn_path = dir.path().join("asn.mmdb");
    let mapped = Ipv4Addr::new(203, 0, 113, 10);
    let unmapped = Ipv4Addr::new(192, 0, 2, 99);
    write_test_asn_mmdb(&asn_path, mapped, 64_496, "Test ASN");

    let hub = flux::enrich::EnrichHub::build(
        Some(asn_path),
        None,
        Vec::new(),
        Vec::new(),
        false,
        None,
        Some("Unknown".into()),
    )
    .expect("hub");
    let mut ctx = EvalContext {
        enrich: Some(hub.clone()),
        ..EvalContext::default()
    };
    ctx.enrich_needs.client_asn = true;
    let rec = sample_record(unmapped.octets(), Ipv4Addr::new(1, 1, 1, 1).octets());
    let filter = CompiledFilter::default();
    let (counts, _) = build_counts_filtered(std::slice::from_ref(&rec), &[], &filter, &ctx);
    let rows = rows_for_view(&counts, &ViewId::ClientAsn, false, false);
    assert!(rows.iter().any(|(k, c)| k == "Unknown" && *c == 1));
    assert_eq!(counts.enrichment_misses.client_asn, 1);
    hub.shutdown();
}

#[test]
fn enrich_miss_counter_without_default() {
    let dir = TempDir::new().expect("tempdir");
    let asn_path = dir.path().join("asn.mmdb");
    let mapped = Ipv4Addr::new(203, 0, 113, 10);
    let unmapped = Ipv4Addr::new(192, 0, 2, 99);
    write_test_asn_mmdb(&asn_path, mapped, 64501, "Mapped");

    let hub = flux::enrich::EnrichHub::build(
        Some(asn_path),
        None,
        Vec::new(),
        Vec::new(),
        false,
        None,
        None,
    )
    .expect("hub");
    let mut ctx = EvalContext {
        enrich: Some(hub.clone()),
        ..EvalContext::default()
    };
    ctx.enrich_needs.client_asn = true;
    let rec1 = sample_record(mapped.octets(), Ipv4Addr::new(1, 1, 1, 1).octets());
    let rec2 = sample_record(unmapped.octets(), Ipv4Addr::new(1, 1, 1, 1).octets());
    let filter = CompiledFilter::default();
    let (counts, _) = build_counts_filtered(&[rec1, rec2], &[], &filter, &ctx);
    assert_eq!(counts.enrichment_misses.client_asn, 1);
    let rows = rows_for_view(&counts, &ViewId::ClientAsn, false, false);
    assert_eq!(rows.len(), 1);
    hub.shutdown();
}

#[test]
fn cidr_client_group_view_unmatched_row() {
    let dir = TempDir::new().expect("tempdir");
    let map_path = dir.path().join("groups.cidr");
    std::fs::write(&map_path, "10.0.0.0/8 office\n").expect("write cidr");
    let hub = flux::enrich::EnrichHub::build(
        None,
        None,
        vec![("groups".into(), map_path)],
        Vec::new(),
        false,
        None,
        None,
    )
    .expect("hub");
    let ctx = EvalContext {
        enrich: Some(hub.clone()),
        ..EvalContext::default()
    };
    let client = Ipv4Addr::new(192, 0, 2, 5);
    let rec = sample_record(client.octets(), Ipv4Addr::new(8, 8, 8, 8).octets());
    let filter = CompiledFilter::default();
    let (counts, _) = build_counts_filtered(std::slice::from_ref(&rec), &[], &filter, &ctx);
    let rows = rows_for_view(&counts, &ViewId::Group("groups".into()), false, false);
    assert!(rows.iter().any(|(k, c)| k == "(unmatched)" && *c == 1));
    hub.shutdown();
}

#[test]
fn enrich_cache_writer_persists_asn_rows() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("cdt/delve/enrichment.sqlite");
    unsafe {
        std::env::set_var("XDG_DATA_HOME", dir.path());
    }
    let asn_path = dir.path().join("asn.mmdb");
    let client = Ipv4Addr::new(203, 0, 113, 55);
    write_test_asn_mmdb(&asn_path, client, 64500, "Cache ASN");

    let hub_on = flux::enrich::EnrichHub::build(
        Some(asn_path.clone()),
        None,
        Vec::new(),
        Vec::new(),
        true,
        None,
        None,
    )
    .expect("hub");
    let mut ctx = EvalContext {
        enrich: Some(hub_on.clone()),
        ..EvalContext::default()
    };
    ctx.enrich_needs.client_asn = true;
    let rec = sample_record(client.octets(), Ipv4Addr::new(1, 1, 1, 1).octets());
    let _ = build_counts_filtered(
        std::slice::from_ref(&rec),
        &[],
        &CompiledFilter::default(),
        &ctx,
    );
    hub_on.shutdown();

    let cache = SqliteEnrichmentCache::open(&db_path).expect("open cache");
    let before = cache.asn_stats().expect("stats");
    assert!(before >= 1, "expected asn_cache rows, got {before}");

    let hub_off = flux::enrich::EnrichHub::build(
        Some(asn_path),
        None,
        Vec::new(),
        Vec::new(),
        false,
        None,
        None,
    )
    .expect("hub off");
    let ctx2 = EvalContext {
        enrich: Some(hub_off.clone()),
        ..EvalContext::default()
    };
    let _ = build_counts_filtered(
        std::slice::from_ref(&rec),
        &[],
        &CompiledFilter::default(),
        &ctx2,
    );
    hub_off.shutdown();
    let after = cache.asn_stats().expect("stats");
    assert_eq!(after, before);

    unsafe {
        std::env::remove_var("XDG_DATA_HOME");
    }
}
