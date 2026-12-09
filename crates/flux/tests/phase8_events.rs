mod common;

use std::process::Command;

use flux::options::{EventsMode, FluxOptions, OptionsError};
use serde_json::Value;
use tempfile::tempdir;

fn flux(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_flux"))
        .args(args)
        .output()
        .expect("flux")
}

fn ndjson_lines(stdout: &[u8]) -> Vec<Value> {
    _stdout_lines(stdout)
        .into_iter()
        .filter_map(|l| serde_json::from_str(&l).ok())
        .collect()
}

fn json_lines_excluding_complete(stdout: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(stdout)
        .lines()
        .map(str::trim)
        .filter(|s| s.starts_with('{'))
        .filter(|s| !s.contains("\"event\":\"complete\""))
        .map(|s| s.to_string())
        .collect()
}

fn _stdout_lines(stdout: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(stdout)
        .lines()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

#[test]
fn events_stdout_suppresses_tables() {
    let dir = tempdir().unwrap();
    common::regenerate_fixtures(dir.path());
    let pcap = dir.path().join("udp-basic.pcap");
    let out = flux(&[
        "watch",
        "-r",
        pcap.to_str().unwrap(),
        "+views=src,qtype",
        "+events",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("==="), "tables leaked: {stdout}");
    let lines = ndjson_lines(&out.stdout);
    assert!(!lines.is_empty());
    assert!(lines.iter().any(|v| v["event"] == "complete"));
}

#[test]
fn events_equals_and_dash_match_bare_events() {
    let dir = tempdir().unwrap();
    common::regenerate_fixtures(dir.path());
    let pcap = dir.path().join("udp-basic.pcap");
    let base = flux(&[
        "watch",
        "-r",
        pcap.to_str().unwrap(),
        "+views=src",
        "+events",
    ]);
    for flag in ["+events=", "+events=-"] {
        let out = flux(&["watch", "-r", pcap.to_str().unwrap(), "+views=src", flag]);
        assert!(out.status.success());
        assert_eq!(
            json_lines_excluding_complete(&out.stdout),
            json_lines_excluding_complete(&base.stdout),
            "flag {flag}"
        );
    }
}

#[test]
fn noevents_last_wins_and_parsing() {
    let o = FluxOptions::parse(&["+events".into(), "+noevents".into()]).unwrap();
    assert_eq!(o.events, EventsMode::Off);
    let o2 = FluxOptions::parse(&["+noevents".into(), "+events".into()]).unwrap();
    assert!(matches!(o2.events, EventsMode::Stdout));

    let dir = tempdir().unwrap();
    common::regenerate_fixtures(dir.path());
    let pcap = dir.path().join("udp-basic.pcap");
    let out = flux(&[
        "watch",
        "-r",
        pcap.to_str().unwrap(),
        "+events",
        "+noevents",
    ]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("==="));
    assert!(ndjson_lines(&out.stdout).is_empty());
}

#[test]
fn events_interval_rejects_empty_and_zero() {
    for tok in ["+events-interval=", "+events-interval=0s"] {
        let err = FluxOptions::parse(&[tok.into()]).unwrap_err();
        let msg = err.to_string();
        assert!(
            matches!(
                err,
                OptionsError::MissingValue(_) | OptionsError::InvalidValue { .. }
            ),
            "{msg}"
        );
        assert!(msg.contains("events-interval"), "{msg}");
    }
}

#[test]
fn snapshot_order_view_then_summary_shared_seq() {
    let dir = tempdir().unwrap();
    common::regenerate_fixtures(dir.path());
    let pcap = dir.path().join("udp-basic.pcap");
    let out = flux(&[
        "watch",
        "-r",
        pcap.to_str().unwrap(),
        "+views=src,qtype",
        "+events",
    ]);
    assert!(out.status.success());
    let raw: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    let complete_idx = raw.iter().position(|v| v["event"] == "complete").unwrap();
    let snaps: Vec<&Value> = raw[..complete_idx]
        .iter()
        .filter(|v| v.get("seq").is_some())
        .collect();
    assert!(snaps.len() >= 3);
    let seq = snaps[0]["seq"].as_u64().unwrap();
    let views: Vec<_> = snaps
        .iter()
        .filter(|v| v["event"] == "view")
        .map(|v| v["view"].as_str().unwrap())
        .collect();
    assert_eq!(views, vec!["src", "qtype"]);
    assert_eq!(snaps.iter().filter(|v| v["event"] == "summary").count(), 1);
    for line in snaps {
        assert_eq!(line["seq"].as_u64(), Some(seq));
        assert!(line.get("ts").and_then(|t| t.as_str()).is_some());
    }
    assert_eq!(raw.last().unwrap()["event"], "complete");
    assert_eq!(raw.last().unwrap()["reason"], "eof");
}

#[test]
fn replay_default_one_snapshot_large_pcap() {
    let dir = tempdir().unwrap();
    common::regenerate_fixtures(dir.path());
    let pcap = dir.path().join("large.pcap");
    let out = flux(&[
        "watch",
        "-r",
        pcap.to_str().unwrap(),
        "+views=src",
        "+events",
    ]);
    assert!(out.status.success());
    let lines = ndjson_lines(&out.stdout);
    let summaries = lines.iter().filter(|v| v["event"] == "summary").count();
    assert_eq!(summaries, 1, "expected one snapshot on replay default");
    assert!(lines.len() < 500, "too many lines for snapshot mode");
}

#[test]
fn replay_interval_produces_series() {
    let dir = tempdir().unwrap();
    common::regenerate_fixtures(dir.path());
    let pcap = dir.path().join("large.pcap");
    let out = flux(&[
        "watch",
        "-r",
        pcap.to_str().unwrap(),
        "+views=src",
        "+events",
        "+events-interval=1000s",
    ]);
    assert!(out.status.success());
    let summaries: Vec<_> = ndjson_lines(&out.stdout)
        .into_iter()
        .filter(|v| v["event"] == "summary")
        .collect();
    assert!(
        summaries.len() >= 10 && summaries.len() <= 14,
        "snapshots={}",
        summaries.len()
    );
}

#[test]
fn replay_events_deterministic() {
    let dir = tempdir().unwrap();
    common::regenerate_fixtures(dir.path());
    let pcap = dir.path().join("large.pcap");
    let args = [
        "watch",
        "-r",
        pcap.to_str().unwrap(),
        "+views=src,qtype",
        "+events",
        "+events-interval=1000s",
    ];
    let a = flux(&args);
    let b = flux(&args);
    assert!(a.status.success() && b.status.success());
    let strip_complete = |stdout: &[u8]| {
        String::from_utf8_lossy(stdout)
            .lines()
            .filter(|l| !l.contains("\"event\":\"complete\""))
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert_eq!(strip_complete(&a.stdout), strip_complete(&b.stdout));
}

#[test]
fn view_rows_match_batch_tables() {
    let dir = tempdir().unwrap();
    common::regenerate_fixtures(dir.path());
    let pcap = dir.path().join("udp-basic.pcap");
    let batch = flux(&[
        "watch",
        "-r",
        pcap.to_str().unwrap(),
        "+views=src",
        "+limit=5",
    ]);
    let events = flux(&[
        "watch",
        "-r",
        pcap.to_str().unwrap(),
        "+views=src",
        "+limit=5",
        "+events",
    ]);
    assert!(batch.status.success() && events.status.success());
    let batch_out = String::from_utf8_lossy(&batch.stdout);
    let view_line = ndjson_lines(&events.stdout)
        .into_iter()
        .find(|v| v["event"] == "view" && v["view"] == "src")
        .expect("src view");
    let rows = view_line["rows"].as_array().expect("rows");
    for row in rows {
        let key = row["key"].as_str().unwrap();
        let count = row["count"].as_u64().unwrap();
        assert!(
            batch_out.contains(key),
            "batch missing key {key} count {count}"
        );
        assert!(
            batch_out.contains(&count.to_string()),
            "batch missing count {count} for {key}"
        );
    }
}

#[test]
fn events_file_beside_tables() {
    let dir = tempdir().unwrap();
    common::regenerate_fixtures(dir.path());
    let pcap = dir.path().join("udp-basic.pcap");
    let ndjson_path = dir.path().join("out.ndjson");
    let path_arg = format!("+events={}", ndjson_path.display());
    let out = flux(&[
        "watch",
        "-r",
        pcap.to_str().unwrap(),
        "+views=src",
        &path_arg,
    ]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("==="));
    let file = std::fs::read_to_string(&ndjson_path).unwrap();
    assert!(file.contains("\"event\":\"complete\""));
}

#[test]
fn unwritable_events_path_fails() {
    let dir = tempdir().unwrap();
    common::regenerate_fixtures(dir.path());
    let pcap = dir.path().join("udp-basic.pcap");
    let out = flux(&[
        "watch",
        "-r",
        pcap.to_str().unwrap(),
        "+events=/proc/flux-nope/out.ndjson",
    ]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("events") || err.contains("open"));
}

#[test]
fn events_route_through_sink_file_impl() {
    let dir = tempdir().unwrap();
    common::regenerate_fixtures(dir.path());
    let pcap = dir.path().join("udp-basic.pcap");
    let ndjson = dir.path().join("sink.ndjson");
    let out = flux(&[
        "watch",
        "-r",
        pcap.to_str().unwrap(),
        "+views=src",
        &format!("+events={}", ndjson.display()),
    ]);
    assert!(out.status.success());
    let text = std::fs::read_to_string(&ndjson).unwrap();
    assert!(text.contains(r#""event":"view""#) || text.contains(r#""event": "view""#));
    assert!(text.contains(r#""event":"summary""#) || text.contains(r#""event": "summary""#));
}
