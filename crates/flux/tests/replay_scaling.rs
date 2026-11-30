use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use tempfile::tempdir;

fn regenerate_fixtures(dir: &Path) {
    let status = Command::new(env!("CARGO"))
        .args(["run", "-p", "flux", "--example", "make-fixtures", "--"])
        .arg(dir)
        .status()
        .expect("make-fixtures");
    assert!(status.success());
}

/// Copy the first `keep` records of a classic little-endian pcap.
fn truncate_pcap(src: &Path, dst: &Path, keep: usize) {
    let data = std::fs::read(src).unwrap();
    let mut off = 24;
    for _ in 0..keep {
        let incl = u32::from_le_bytes(data[off + 8..off + 12].try_into().unwrap()) as usize;
        off += 16 + incl;
    }
    std::fs::write(dst, &data[..off]).unwrap();
}

fn replay_time(pcap: &Path) -> Duration {
    let start = Instant::now();
    let out = Command::new(env!("CARGO_BIN_EXE_flux"))
        .args([
            "watch",
            "-r",
            pcap.to_str().unwrap(),
            "+pairing=off",
            "+views=src",
        ])
        .output()
        .expect("flux");
    assert!(out.status.success());
    start.elapsed()
}

/// Per-packet bookkeeping must not rescan or clone every stored record: replay time has to
/// grow roughly linearly with the packet count (4x packets ≈ 4x time; quadratic ≈ 16x).
#[test]
fn replay_time_scales_linearly_with_packet_count() {
    let dir = tempdir().unwrap();
    regenerate_fixtures(dir.path());
    let large = dir.path().join("large.pcap");
    let quarter = dir.path().join("quarter.pcap");
    truncate_pcap(&large, &quarter, 3_000);

    let small = replay_time(&quarter).max(Duration::from_millis(50));
    let full = replay_time(&large);
    assert!(
        full < small * 10,
        "12k-packet replay took {full:?}, 3k-packet replay took {small:?}"
    );
}
