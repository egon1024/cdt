//! Flux — live DNS traffic observer.

pub mod args;
pub mod capture;
pub mod cli;
pub mod enrich;
pub mod events;
pub mod filter;
pub mod fixtures;
pub mod flow;
pub mod opcode;
pub mod options;
pub mod parse;
pub mod pipeline;
pub mod qtype;
pub mod rcode;
pub mod scale;
pub mod validate;
pub mod view;
pub mod watch_options_help;
pub mod window;

pub use args::Cli;
pub use watch_options_help::{WATCH_FEATURES_GUIDE, WATCH_MAN_SECTIONS_ROFF, WATCH_OPTIONS_HELP};
