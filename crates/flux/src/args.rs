use clap::{Parser, Subcommand};

use crate::watch_options_help::{WATCH_FEATURES_GUIDE, WATCH_OPTIONS_HELP};

const FLUX_LONG_ABOUT: &str = include_str!("../../../docs/flux/man/flux-long-about.txt");
const FLUX_WATCH_LONG_ABOUT: &str = include_str!("../../../docs/flux/man/watch-long-about.txt");
const FLUX_VALIDATE_LONG_ABOUT: &str =
    include_str!("../../../docs/flux/man/validate-long-about.txt");

#[cfg(target_os = "linux")]
const FLUX_LONG_VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (cdt-flux-v1 through phase 8 events, docs, and release)"
);

#[cfg(not(target_os = "linux"))]
const FLUX_LONG_VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (cdt-flux-v1 through phase 8; replay-only on this OS)"
);

#[derive(Debug, Parser)]
#[command(
    name = "flux",
    version,
    long_version = FLUX_LONG_VERSION,
    about = "Live DNS traffic observer",
    long_about = FLUX_LONG_ABOUT,
    after_long_help = "Full guide: /usr/share/doc/cdt/docs/flux.md (or docs/flux.md in source tarballs).\n\
Topic guides under docs/flux/: concepts, options, filters, views, events, capture, enrichment, listeners.\n\
See also: flux-watch(1), flux-validate(1)."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    #[command(
        about = "Observe live DNS traffic or replay a capture file",
        long_about = FLUX_WATCH_LONG_ABOUT,
        before_long_help = WATCH_FEATURES_GUIDE,
        after_long_help = WATCH_OPTIONS_HELP
    )]
    Watch(WatchArgs),
    #[command(
        about = "Validate saved filter YAML offline",
        long_about = FLUX_VALIDATE_LONG_ABOUT
    )]
    Validate(ValidateArgs),
}

#[derive(Debug, Parser)]
pub struct WatchArgs {
    /// Network interface(s) for live capture (`eth0,lo`, or `eth0:threads=4`). Omit `-i` to
    /// capture every interface that is up (including loopback), minus any `+exclude-iface` match.
    #[arg(short = 'i')]
    pub interfaces: Vec<String>,

    /// Read packets from a pcap or pcapng file (`-` for stdin)
    #[arg(short = 'r')]
    pub read_file: Option<String>,

    /// Trailing dig-style options (`+window=30s`, `+views=src,qtype`, …)
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub options: Vec<String>,
}

#[derive(Debug, Parser)]
pub struct ValidateArgs {
    /// Filter or data-source YAML paths (one or more)
    pub files: Vec<String>,
}

impl Cli {
    pub fn parse_and_run() -> Result<(), crate::cli::CliError> {
        Self::parse().run()
    }

    pub fn run(self) -> Result<(), crate::cli::CliError> {
        crate::cli::run(self)
    }
}
