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

// `dup-two-iface.pcapng` holds one query captured on both br0 and v0.

#[test]
fn duplicated_replay_always_reports_overlap() {
    let dir = tempdir().unwrap();
    regenerate_fixtures(dir.path());
    let pcap = dir.path().join("dup-two-iface.pcapng");
    for _ in 0..5 {
        let out = Command::new(env!("CARGO_BIN_EXE_flux"))
            .args(["watch", "-r", pcap.to_str().unwrap(), "+views=iface"])
            .output()
            .expect("flux");
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stdout.contains("br0 × v0: 100%"), "{stdout}");
        assert!(stderr.contains("high overlap (100%)"), "{stderr}");
    }
}
