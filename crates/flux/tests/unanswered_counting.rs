use std::path::Path;
use std::process::Command;

use tempfile::tempdir;

fn regenerate_fixtures(dir: &Path) {
    let status = Command::new(env!("CARGO"))
        .args(["run", "-p", "flux", "--example", "make-fixtures", "--"])
        .arg(dir)
        .status()
        .expect("make-fixtures");
    assert!(status.success());
}

fn replay(pcap: &Path, extra: &[&str]) -> String {
    let mut args = vec!["watch", "-r", pcap.to_str().unwrap()];
    args.extend_from_slice(extra);
    let out = Command::new(env!("CARGO_BIN_EXE_flux"))
        .args(&args)
        .output()
        .expect("flux");
    assert!(out.status.success());
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Whitespace-separated columns of the first table row whose key is `key`.
fn row(out: &str, key: &str) -> Vec<String> {
    out.lines()
        .map(|l| l.split_whitespace().map(String::from).collect::<Vec<_>>())
        .find(|cols| cols.first().map(String::as_str) == Some(key))
        .unwrap_or_else(|| panic!("no row for {key} in:\n{out}"))
}

// `unanswered.pcap` holds 20 queries to 192.0.2.53 and no responses.

#[test]
fn unanswered_queries_are_not_counted_twice() {
    let dir = tempdir().unwrap();
    regenerate_fixtures(dir.path());
    let out = replay(&dir.path().join("unanswered.pcap"), &["+views=dst"]);
    assert_eq!(row(&out, "192.0.2.53")[1], "20", "{out}");
    assert!(out.contains("counted 20 in window"), "{out}");
    assert!(out.contains("dns_msgs=20"), "{out}");
}

#[test]
fn latency_view_reports_unanswered_queries() {
    let dir = tempdir().unwrap();
    regenerate_fixtures(dir.path());
    let out = replay(&dir.path().join("unanswered.pcap"), &["+views=latency-dst"]);
    assert_eq!(row(&out, "192.0.2.53").last().unwrap(), "20", "{out}");
}

#[test]
fn unanswered_preset_counts_each_timed_out_query_once() {
    let dir = tempdir().unwrap();
    regenerate_fixtures(dir.path());
    let out = replay(
        &dir.path().join("unanswered.pcap"),
        &["+preset=unanswered", "+views=dst"],
    );
    assert_eq!(row(&out, "192.0.2.53")[1], "20", "{out}");
    assert!(out.contains("20 of 20"), "{out}");
}

#[test]
fn pairing_does_not_inflate_query_counts() {
    let dir = tempdir().unwrap();
    regenerate_fixtures(dir.path());
    let pcap = dir.path().join("large.pcap");
    let paired = replay(&pcap, &["+views=src"]);
    let unpaired = replay(&pcap, &["+views=src", "+pairing=off"]);
    assert!(paired.contains("counted 12000 in window"), "{paired}");
    assert!(unpaired.contains("counted 12000 in window"), "{unpaired}");
}
