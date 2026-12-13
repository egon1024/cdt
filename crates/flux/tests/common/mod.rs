//! Shared helpers for flux integration tests.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// Regenerate deterministic pcaps under `dir`. Serialized across processes so
/// parallel tests do not spike CPU/memory by writing the large fixture at once.
pub fn regenerate_fixtures(dir: &Path) {
    let _process = MakeFixturesLock::acquire();
    let _in_process = in_process_fixtures_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    flux::fixtures::write_all(dir).unwrap_or_else(|e| {
        panic!("make-fixtures failed for {}: {e}", dir.display());
    });
}

/// Fail with the exit status (including any terminating signal) and stderr of a `flux` run.
#[allow(dead_code)]
pub fn assert_success(out: &std::process::Output, what: &str) {
    assert!(
        out.status.success(),
        "{what}: flux {}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn in_process_fixtures_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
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
