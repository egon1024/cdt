mod common;

use std::process::Command;

use tempfile::tempdir;

// `dup-two-iface.pcapng` holds one query captured on both br0 and v0.

#[test]
fn duplicated_replay_always_reports_overlap() {
    let dir = tempdir().unwrap();
    common::regenerate_fixtures(dir.path());
    let pcap = dir.path().join("dup-two-iface.pcapng");
    for _ in 0..5 {
        let out = Command::new(env!("CARGO_BIN_EXE_flux"))
            .args(["watch", "-r", pcap.to_str().unwrap(), "+views=iface"])
            .output()
            .expect("flux");
        common::assert_success(&out, "dup-two-iface replay");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stdout.contains("br0 × v0: 100%"), "{stdout}");
        assert!(stderr.contains("high overlap (100%)"), "{stderr}");
    }
}
