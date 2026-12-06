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
