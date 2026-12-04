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
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

// `udp-basic.pcap` holds 5 queries and 3 responses.

#[test]
fn qr_selection_controls_counted_messages_and_status() {
    let dir = tempdir().unwrap();
    regenerate_fixtures(dir.path());
    let pcap = dir.path().join("udp-basic.pcap");
    for (qr, n) in [("query", 5), ("response", 3), ("both", 8)] {
        let out = replay(&pcap, &[&format!("+qr={qr}"), "+views=src"]);
        assert!(
            out.contains(&format!("Sources ({n} messages)")),
            "+qr={qr}: {out}"
        );
        assert!(out.contains(&format!("| qr={qr} |")), "+qr={qr}: {out}");
        assert!(out.contains("filter none"), "+qr={qr}: {out}");
    }
}

#[test]
fn fragmented_fixture_is_a_response() {
    let dir = tempdir().unwrap();
    regenerate_fixtures(dir.path());
    let pcap = dir.path().join("fragmented.pcap");
    let response = replay(&pcap, &["+qr=response", "+views=src"]);
    assert!(response.contains("Sources (1 messages)"), "{response}");
    let query = replay(&pcap, &["+qr=query", "+views=src"]);
    assert!(query.contains("Sources (0 messages)"), "{query}");
}
