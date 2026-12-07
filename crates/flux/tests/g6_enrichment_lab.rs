//! Regression checks for OpenSpec G6 lab step 1 (missing ASN database notice).

use std::process::Command;

fn regenerate_fixtures(dir: &std::path::Path) {
    let status = Command::new(env!("CARGO"))
        .args([
            "run",
            "-q",
            "-p",
            "flux",
            "--example",
            "make-fixtures",
            "--",
        ])
        .arg(dir)
        .status()
        .expect("make-fixtures");
    assert!(status.success());
}

#[test]
fn missing_asn_db_notice_for_client_asn_view() {
    let bin = env!("CARGO_BIN_EXE_flux");
    let dir = tempfile::tempdir().expect("tempdir");
    regenerate_fixtures(dir.path());
    let pcap = dir.path().join("udp-basic.pcap");
    let out = Command::new(bin)
        .args([
            "watch",
            "-r",
            pcap.to_str().expect("pcap path"),
            "+views=client-asn",
        ])
        .output()
        .expect("flux watch");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("asn database not configured") || stderr.contains("+asn-db"),
        "expected missing ASN notice, got: {stderr}"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Client ASN"), "stdout: {stdout}");
}

#[test]
fn enrichment_geo_fixture_produces_asn_rows_with_test_mmdb() {
    use std::net::Ipv4Addr;

    use flux::enrich::EnrichHub;
    use flux::filter::{CompiledFilter, EvalContext};
    use flux::options::ViewId;
    use flux::parse::{DnsName, ObservationRecord, QnameHash, TransportProto};
    use flux::view::{build_counts_filtered, rows_for_view};
    use mmdb_writer::{Value, Writer};
    use tempfile::TempDir;

    let dir = TempDir::new().expect("tempdir");
    regenerate_fixtures(dir.path());
    let asn_path = dir.path().join("asn.mmdb");
    let client = Ipv4Addr::new(8, 8, 4, 4);
    let mut writer = Writer::new("GeoLite2-ASN");
    let net: ipnet::IpNet = format!("{client}/32").parse().expect("net");
    writer
        .insert_value(
            net,
            Value::map([
                ("autonomous_system_number", Value::from(15_169u32)),
                ("autonomous_system_organization", Value::from("Google")),
            ]),
        )
        .expect("insert");
    std::fs::write(&asn_path, writer.to_bytes().expect("bytes")).expect("write");

    let hub = EnrichHub::build(
        Some(asn_path),
        None,
        Vec::new(),
        Vec::new(),
        false,
        None,
        None,
    )
    .expect("hub");
    let ctx = EvalContext {
        enrich: Some(hub.clone()),
        enrich_needs: flux::enrich::EnrichmentNeeds {
            client_asn: true,
            ..Default::default()
        },
        ..EvalContext::default()
    };
    let rec = ObservationRecord {
        slice_sec: 0,
        iface: flux::capture::IfaceName::new("eth0"),
        vlan: None,
        family: flux::options::AddressFamily::V4,
        transport: TransportProto::Udp,
        src_ip: {
            let mut b = [0u8; 16];
            b[..4].copy_from_slice(&client.octets());
            b
        },
        src_len: 4,
        dst_ip: {
            let mut b = [0u8; 16];
            b[..4].copy_from_slice(&[8, 8, 8, 8]);
            b
        },
        dst_len: 4,
        src_port: 53_000,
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
    };
    let (counts, _) = build_counts_filtered(
        std::slice::from_ref(&rec),
        &[],
        &CompiledFilter::default(),
        &ctx,
    );
    let rows = rows_for_view(&counts, &ViewId::ClientAsn, false);
    assert!(rows.iter().any(|(k, _)| k.contains("15169")), "{rows:?}");
    assert!(
        dir.path().join("enrichment-geo.pcap").exists(),
        "regenerate fixtures should write enrichment-geo.pcap"
    );
    hub.shutdown();
}
