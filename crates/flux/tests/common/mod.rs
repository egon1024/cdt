//! Shared helpers for flux integration tests.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Regenerate deterministic pcaps under `dir`. Serialized across processes so
/// parallel `cargo test` binaries do not nest `cargo run` and fail the build.
pub fn regenerate_fixtures(dir: &Path) {
    let _lock = MakeFixturesLock::acquire();
    if let Some(bin) = make_fixtures_binary() {
        let status = Command::new(bin).arg(dir).status().expect("make-fixtures");
        assert!(
            status.success(),
            "make-fixtures failed for {}",
            dir.display()
        );
        return;
    }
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
        .expect("make-fixtures spawn");
    assert!(
        status.success(),
        "make-fixtures failed for {}",
        dir.display()
    );
}

fn lock_file_path() -> PathBuf {
    let base = option_env!("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target"));
    base.join(".flux-make-fixtures.lock")
}

struct MakeFixturesLock(File);

impl MakeFixturesLock {
    fn acquire() -> Self {
        let path = lock_file_path();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&path)
            .expect("open make-fixtures lock");
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            assert_eq!(rc, 0, "flock LOCK_EX: {}", std::io::Error::last_os_error());
        }
        Self(file)
    }
}

impl Drop for MakeFixturesLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        unsafe {
            use std::os::fd::AsRawFd;
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn make_fixtures_binary() -> Option<PathBuf> {
    if let Some(bin) = option_env!("CARGO_BIN_EXE_make-fixtures") {
        let p = PathBuf::from(bin);
        if p.exists() {
            return Some(p);
        }
    }
    let flux = PathBuf::from(env!("CARGO_BIN_EXE_flux"));
    let parent = flux.parent()?;
    for name in ["make-fixtures", "make-fixtures.exe"] {
        let candidate = parent.join("examples").join(name);
        if candidate.exists() {
            return Some(candidate);
        }
    }
    None
}
