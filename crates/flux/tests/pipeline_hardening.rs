mod common;

use std::fs;
use std::process::Command;
use tempfile::tempdir;

fn flux(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_flux"))
        .args(args)
        .output()
        .expect("flux")
}

#[test]
fn replay_rejects_events_same_file() {
    let dir = tempdir().unwrap();
    common::regenerate_fixtures(dir.path());
    let pcap = dir.path().join("udp-basic.pcap");
    let events = format!("+events={}", pcap.display());
    let out = flux(&["watch", "-r", pcap.to_str().unwrap(), &events]);
    assert!(
        !out.status.success(),
        "must fail when -r and +events= same path"
    );
    let err = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        err.contains("must not refer to the same file"),
        "unexpected message: {err}"
    );
    let meta = fs::metadata(&pcap).unwrap();
    assert!(meta.len() > 0, "pcap must not be truncated");
}

#[test]
fn overload_drop_refuses_when_mem_budget_tiny_on_replay() {
    let dir = tempdir().unwrap();
    common::regenerate_fixtures(dir.path());
    let pcap = dir.path().join("large.pcap");
    let out = flux(&[
        "watch",
        "-r",
        pcap.to_str().unwrap(),
        "+mem=1KiB",
        "+overload=drop",
        "+window=all",
        "+views=src",
    ]);
    common::assert_success(&out, "replay with drop overload");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        text.contains("refused=") && text.contains("drop"),
        "status should show drop overload refusal: {text}"
    );
}
