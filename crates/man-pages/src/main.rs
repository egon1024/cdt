use std::env;
use std::fs;
use std::path::PathBuf;

use clap::CommandFactory;

fn main() {
    let out_dir = env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("packaging/man"));

    fs::create_dir_all(&out_dir).expect("create man output directory");

    let delve_cmd = delve::args::Cli::command();
    clap_mangen::generate_to(delve_cmd, &out_dir).expect("generate delve.1");

    let cdt_cmd = cdt::args::Cli::command();
    clap_mangen::generate_to(cdt_cmd, &out_dir).expect("generate cdt.1");

    let flux_cmd = flux::Cli::command();
    clap_mangen::generate_to(flux_cmd, &out_dir).expect("generate flux.1");
    enrich_flux_man_pages(&out_dir);
    insert_flux_watch_feature_sections(&out_dir.join("flux-watch.1"));
}

fn enrich_flux_man_pages(out_dir: &std::path::Path) {
    insert_section_before_version(
        &out_dir.join("flux.1"),
        ".SH SEE ALSO\n\
.BR flux-watch (1),\n\
.BR flux-validate (1),\n\
.BR delve (1),\n\
.BR tcpdump (8)\n\n\
Documentation tree: docs/flux.md and docs/flux/\n",
    );
    insert_section_before_version(
        &out_dir.join("flux-watch.1"),
        ".SH SEE ALSO\n\
.BR flux (1),\n\
docs/flux/events.md (NDJSON snapshots),\n\
docs/flux/views.md (view names and TUI keys),\n\
.BR delve-trace (1)\n",
    );
    insert_section_before_version(
        &out_dir.join("flux-validate.1"),
        ".SH SEE ALSO\n\
.BR flux (1),\n\
docs/flux/filters.md (saved filters and presets)\n",
    );
}

fn insert_flux_watch_feature_sections(path: &std::path::Path) {
    let Ok(mut content) = fs::read_to_string(path) else {
        return;
    };
    if content.contains(".SH CAPTURE AND LISTENERS") {
        return;
    }
    let Some(pos) = content.find(".SH OPTIONS") else {
        return;
    };
    let mut block = flux::WATCH_MAN_SECTIONS_ROFF.to_string();
    if !block.ends_with('\n') {
        block.push('\n');
    }
    content.insert_str(pos, &block);
    let _ = fs::write(path, content);
}

fn insert_section_before_version(path: &std::path::Path, section: &str) {
    let Ok(mut content) = fs::read_to_string(path) else {
        return;
    };
    if content.contains(".SH SEE ALSO") {
        return;
    }
    if let Some(pos) = content.find(".SH VERSION") {
        content.insert_str(pos, section);
    } else {
        content.push('\n');
        content.push_str(section);
    }
    let _ = fs::write(path, content);
}
