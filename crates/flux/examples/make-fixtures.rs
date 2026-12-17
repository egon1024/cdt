//! Generate deterministic DNS pcaps for flux tests and labs.
use std::env;
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir: PathBuf = env::args()
        .nth(1)
        .expect("usage: make-fixtures <dir>")
        .into();
    flux::fixtures::write_all(&dir)?;
    Ok(())
}
