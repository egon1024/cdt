use std::process::Command;

use flux::watch_options_help::{WATCH_OPTIONS_HELP, watch_setting_option_keys};

#[test]
fn watch_options_help_lists_every_setting_key() {
    for key in watch_setting_option_keys() {
        let needle = format!("+{key}");
        assert!(
            WATCH_OPTIONS_HELP.contains(&needle),
            "WATCH_OPTIONS_HELP missing documented key +{key}"
        );
    }
}

#[test]
fn watch_long_help_has_grouped_headings() {
    let bin = env!("CARGO_BIN_EXE_flux");
    let out = Command::new(bin)
        .args(["watch", "--help"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let help = String::from_utf8_lossy(&out.stdout);
    for heading in [
        "FEATURE GUIDE",
        "CAPTURE AND LISTENERS",
        "ROLLING WINDOWS AND TIME",
        "EVENT SNAPSHOTS",
        "DETAILED OPTIONS REFERENCE",
        "Capture and listeners",
        "Pipeline tuning and overload",
    ] {
        assert!(help.contains(heading), "missing heading {heading}");
    }
    assert!(help.contains("+events"));
    assert!(help.contains("+events-interval"));
    assert!(
        !help
            .lines()
            .any(|l| l.trim_start().starts_with("+noevents")),
        "must not document +noevents as an option"
    );
}

#[test]
fn watch_short_help_omits_option_reference() {
    let bin = env!("CARGO_BIN_EXE_flux");
    let out = Command::new(bin).args(["watch", "-h"]).output().unwrap();
    assert!(out.status.success());
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(!help.contains("FEATURE GUIDE"));
    assert!(!help.contains("DETAILED OPTIONS REFERENCE"));
    assert!(
        help.contains("--help"),
        "short help should point to --help: {help}"
    );
}

#[test]
fn flux_top_level_help_points_at_docs() {
    let bin = env!("CARGO_BIN_EXE_flux");
    let out = Command::new(bin).arg("--help").output().unwrap();
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(help.contains("docs/flux.md"));
    assert!(help.contains("flux-watch(1)"));
}

#[test]
fn man_pages_generate_flux() {
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("repo root");
    let out_dir = std::env::temp_dir().join("flux-man-test");
    let _ = std::fs::remove_dir_all(&out_dir);
    let status = Command::new("cargo")
        .current_dir(repo)
        .args(["run", "-q", "-p", "man-pages", "--"])
        .arg(&out_dir)
        .status()
        .expect("cargo run -p man-pages");
    assert!(status.success());
    let top = std::fs::read_to_string(out_dir.join("flux.1")).expect("flux.1");
    assert!(top.contains("watch"));
    assert!(top.contains("validate"));
    assert!(
        top.contains("not record one line per DNS message"),
        "flux.1 DESCRIPTION should include narrative prose"
    );
    assert!(top.contains(".SH SEE ALSO"));
    let watch = std::fs::read_to_string(out_dir.join("flux-watch.1")).expect("flux-watch.1");
    assert!(watch.contains("+events"));
    assert!(watch.contains("Events"));
    assert!(watch.contains("Input modes"));
    assert!(watch.contains(".SH CAPTURE AND LISTENERS"));
    assert!(watch.contains(".SH EVENT SNAPSHOTS"));
    assert!(watch.contains(".SH SEE ALSO"));
    let validate =
        std::fs::read_to_string(out_dir.join("flux-validate.1")).expect("flux-validate.1");
    assert!(validate.contains("saved flux filter YAML"));
    assert!(validate.contains(".SH SEE ALSO"));
}
