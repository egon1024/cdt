//! Path checks for `+events` and replay input.

use std::io;
use std::path::{Path, PathBuf};

use crate::options::{EventsMode, FluxOptions};

/// Returns true when replay input and `+events=` would write the same file
/// (including via symlinks).
pub fn replay_events_same_path(replay_path: &str, options: &FluxOptions) -> io::Result<bool> {
    if !options.events_active() {
        return Ok(false);
    }
    let EventsMode::File(events_path) = &options.events else {
        return Ok(false);
    };
    let Some(a) = resolve_for_collision_check(replay_path, true)? else {
        return Ok(false);
    };
    let Some(b) = resolve_for_collision_check(events_path, false)? else {
        return Ok(false);
    };
    Ok(a == b)
}

fn resolve_for_collision_check(path: &str, must_exist: bool) -> io::Result<Option<PathBuf>> {
    match std::fs::canonicalize(path) {
        Ok(c) => Ok(Some(c)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if must_exist {
                return Err(e);
            }
            let p = Path::new(path);
            let parent = p.parent().unwrap_or(Path::new("."));
            let name = p.file_name().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "events path has no file name")
            })?;
            match std::fs::canonicalize(parent) {
                Ok(parent) => Ok(Some(parent.join(name))),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            }
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn detects_same_path_and_symlink() {
        let dir = tempdir().unwrap();
        let pcap = dir.path().join("cap.pcap");
        fs::write(&pcap, b"fake").unwrap();
        let link = dir.path().join("cap-link.pcap");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&pcap, &link).unwrap();
        #[cfg(not(unix))]
        {
            fs::copy(&pcap, &link).unwrap();
        }
        let opts = FluxOptions::parse(&[format!("+events={}", pcap.display())]).unwrap();
        assert!(
            replay_events_same_path(link.to_str().unwrap(), &opts).unwrap(),
            "symlink to events target"
        );
        assert!(
            replay_events_same_path(pcap.to_str().unwrap(), &opts).unwrap(),
            "identical paths"
        );
        let other = dir.path().join("other.ndjson");
        let opts2 = FluxOptions::parse(&[format!("+events={}", other.display())]).unwrap();
        assert!(
            !replay_events_same_path(pcap.to_str().unwrap(), &opts2).unwrap(),
            "different files"
        );
    }
}
