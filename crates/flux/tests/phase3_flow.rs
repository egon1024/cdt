mod common;

use std::process::Command;

use flux::options::FluxOptions;
use flux::pipeline::{replay_file, replay_file_scaled};
use tempfile::tempdir;

#[test]
fn fragmented_defrag_on_counts_response() {
    let dir = tempdir().unwrap();
    common::regenerate_fixtures(dir.path());
    let bin = env!("CARGO_BIN_EXE_flux");
    let pcap = dir.path().join("fragmented.pcap");
    let out = Command::new(bin)
        .args([
            "watch",
            "-r",
            pcap.to_str().unwrap(),
            "+preset=fragmented",
            "+qr=response",
            "+views=src",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("192.0.2.53"));
}

#[test]
fn fragmented_defrag_off_unparsed_counter() {
    let dir = tempdir().unwrap();
    common::regenerate_fixtures(dir.path());
    let bin = env!("CARGO_BIN_EXE_flux");
    let pcap = dir.path().join("fragmented.pcap");
    let out = Command::new(bin)
        .args([
            "watch",
            "-r",
            pcap.to_str().unwrap(),
            "+defrag=off",
            "+views=src",
        ])
        .output()
        .unwrap();
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("frag_unparsed"));
}

#[test]
fn tcp_modes_split_fixture() {
    let dir = tempdir().unwrap();
    common::regenerate_fixtures(dir.path());
    let bin = env!("CARGO_BIN_EXE_flux");
    let pcap = dir.path().join("tcp-split.pcap");
    let full = Command::new(bin)
        .args([
            "watch",
            "-r",
            pcap.to_str().unwrap(),
            "+tcp=full",
            "+qr=both",
            "+views=transport",
        ])
        .output()
        .unwrap();
    let full_out = String::from_utf8_lossy(&full.stdout);
    assert!(full_out.contains("qr=both"));
    assert!(full_out.contains("Transport (1 messages)"));
    let simple = Command::new(bin)
        .args([
            "watch",
            "-r",
            pcap.to_str().unwrap(),
            "+tcp=simple",
            "+qr=both",
            "+views=transport",
        ])
        .output()
        .unwrap();
    let simple_out = String::from_utf8_lossy(&simple.stdout);
    assert!(simple_out.contains("tcp_unparsed"));
    assert!(simple_out.contains("Transport (0 messages)"));
    let off = Command::new(bin)
        .args([
            "watch",
            "-r",
            pcap.to_str().unwrap(),
            "+tcp=off",
            "+qr=both",
            "+views=transport",
        ])
        .output()
        .unwrap();
    let so = String::from_utf8_lossy(&off.stdout);
    assert!(!so.contains("tcp        1"));
}

#[test]
fn latency_view_on_basic_fixture() {
    let dir = tempdir().unwrap();
    common::regenerate_fixtures(dir.path());
    let bin = env!("CARGO_BIN_EXE_flux");
    let pcap = dir.path().join("udp-basic.pcap");
    let out = Command::new(bin)
        .args([
            "watch",
            "-r",
            pcap.to_str().unwrap(),
            "+views=latency-dst",
            "+qr=both",
            "+pairing=on",
        ])
        .output()
        .unwrap();
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("p50"));
    assert!(s.contains("p95"));
}

#[test]
fn unanswered_preset_lists_queries() {
    let dir = tempdir().unwrap();
    common::regenerate_fixtures(dir.path());
    let bin = env!("CARGO_BIN_EXE_flux");
    let pcap = dir.path().join("unanswered.pcap");
    let out = Command::new(bin)
        .args([
            "watch",
            "-r",
            pcap.to_str().unwrap(),
            "+preset=unanswered",
            "+views=dst",
            "+pair-timeout=1s",
            "+pairing=on",
        ])
        .output()
        .unwrap();
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("192.0.2.53"));
}

#[test]
fn pair_max_eviction_visible() {
    let dir = tempdir().unwrap();
    common::regenerate_fixtures(dir.path());
    let bin = env!("CARGO_BIN_EXE_flux");
    let pcap = dir.path().join("unanswered.pcap");
    let out = Command::new(bin)
        .args([
            "watch",
            "-r",
            pcap.to_str().unwrap(),
            "+pair-max=5",
            "+views=dst",
            "+pairing=on",
        ])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("pair_evicted"));
}

#[test]
fn pairing_off_note() {
    let dir = tempdir().unwrap();
    common::regenerate_fixtures(dir.path());
    let bin = env!("CARGO_BIN_EXE_flux");
    let pcap = dir.path().join("udp-basic.pcap");
    let out = Command::new(bin)
        .args([
            "watch",
            "-r",
            pcap.to_str().unwrap(),
            "+pairing=off",
            "+views=latency-dst",
        ])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("pairing off"));
}

#[test]
fn ede_no_row_when_responses_lack_ede() {
    let dir = tempdir().unwrap();
    common::regenerate_fixtures(dir.path());
    let pcap = dir.path().join("udp-basic.pcap");
    let opts = FluxOptions::parse(&[
        "+qr=response".into(),
        "+views=ede".into(),
        "+ede-show-no-ede=on".into(),
    ])
    .unwrap();
    assert!(opts.ede_show_no_ede);
    let mut events = None;
    let out = replay_file_scaled(pcap.to_str().unwrap(), &opts, &mut events).unwrap();
    assert_eq!(
        out.counts.responses_total, 3,
        "responses_total in window counts"
    );
    assert!(
        out.counts.responses_with_ede < out.counts.responses_total,
        "fixture should include responses without EDE"
    );
    let mut events = None;
    let body = replay_file(pcap.to_str().unwrap(), &opts, &mut events).unwrap();
    assert!(
        body.contains("no EDE"),
        "expected no EDE row in output:\n{body}"
    );
}

#[test]
fn flow_options_parse() {
    let o = FluxOptions::parse(&[
        "+defrag=off".into(),
        "+tcp=simple".into(),
        "+pairing=off".into(),
        "+pair-timeout=2s".into(),
        "+pair-max=99".into(),
    ])
    .unwrap();
    assert!(!o.pairing);
    assert_eq!(o.pair_max, 99);
}
