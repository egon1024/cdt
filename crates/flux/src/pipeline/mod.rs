#[cfg(all(target_os = "linux", feature = "tui"))]
mod config_panel;
mod ingest;
#[cfg(target_os = "linux")]
mod live_batch;
#[cfg(target_os = "linux")]
pub mod live_capture;
mod live_ingest;
mod notices;
mod replay;
mod scaled_replay;
mod stats;
#[cfg(feature = "tui")]
mod tui;
#[cfg(all(target_os = "linux", feature = "tui"))]
mod tui_modal;

pub use notices::SessionNotices;
pub use replay::{ReplayOutcome, replay_file};
pub use scaled_replay::replay_file_scaled;
pub use stats::{StatusBar, StatusLine, WatchInput};

use std::io::Write;

use crate::options::{FluxOptions, WindowMode};
use thiserror::Error;

fn flush_diag_stderr() {
    let _ = std::io::stderr().flush();
}

#[derive(Debug, Error)]
pub enum PipelineError {
    #[error(transparent)]
    Capture(#[from] crate::capture::CaptureError),

    #[cfg(target_os = "linux")]
    #[error(transparent)]
    Live(#[from] crate::capture::LiveCaptureError),

    #[error("{0}")]
    Config(String),

    #[error(transparent)]
    Options(#[from] crate::options::OptionsError),
}

pub fn run_watch(
    interfaces: Vec<String>,
    read_file: Option<&str>,
    mut options: FluxOptions,
    use_tui: bool,
) -> Result<(), PipelineError> {
    if let Some(path) = read_file {
        if !options.options_overrode_window() {
            options.window = WindowMode::All;
        }
        let notice = options.effective_flow_buckets().1;
        if let Some(req) = notice {
            eprintln!(
                "flux: rounded +flow-buckets={req} to {}",
                options.effective_flow_buckets().0
            );
        }
        let mut events = crate::events::open_session(&options).map_err(|e| match e {
            crate::events::EventsOpenError::Path { path, detail } => PipelineError::Config(
                format!("flux watch: cannot open events file {path}: {detail}"),
            ),
            crate::events::EventsOpenError::Io(io) => PipelineError::Config(io.to_string()),
        })?;
        let out = replay_file(path, &options, &mut events)?;
        // Pcap replay always prints batch tables; a TTY must not suppress output (G2 lab).
        // `+events` to stdout suppresses tables and emits NDJSON only.
        let _ = use_tui;
        if !out.is_empty() {
            print!("{out}");
        }
        return Ok(());
    }

    #[cfg(target_os = "linux")]
    {
        let mut events = crate::events::open_session(&options).map_err(|e| match e {
            crate::events::EventsOpenError::Path { path, detail } => PipelineError::Config(
                format!("flux watch: cannot open events file {path}: {detail}"),
            ),
            crate::events::EventsOpenError::Io(io) => PipelineError::Config(io.to_string()),
        })?;
        let table = crate::capture::host_interface_table();
        let listeners =
            crate::capture::resolve_listeners(&interfaces, &options.exclude_iface, &table)
                .map_err(|e| PipelineError::Config(e.to_string()))?;
        if listeners.is_empty() {
            return Err(PipelineError::Config(
                "flux watch: no eligible capture interfaces".into(),
            ));
        }
        eprintln!("{}", crate::capture::opened_interfaces_message(&listeners));
        let session_notices = SessionNotices::for_live_listeners(&listeners);
        session_notices.emit_stderr();
        flush_diag_stderr();
        if listeners.iter().any(|s| s.capture_threads > 1) {
            if let Some(detail) = crate::capture::live::fanout_probe_error() {
                return Err(PipelineError::Config(format!(
                    "flux watch: per-interface capture threads > 1 require Linux PACKET_FANOUT \
                     ({detail}); try `-i <iface>:threads=1` and use `+flow-threads` / `+workers`"
                )));
            }
        }
        let source = live_capture::LivePacketSource::open(&listeners, &options)
            .map_err(PipelineError::Live)?;
        if use_tui {
            return run_live_tui(source, options, listeners, session_notices, &mut events);
        }
        // Headless live: explicit +no-tui, or +events to stdout (TUI and NDJSON do not mix).
        if options.no_tui || options.events_to_stdout() {
            return live_batch::run_live_batch(
                source,
                options,
                listeners,
                session_notices,
                &mut events,
            );
        }
        Err(PipelineError::Config(
            "live capture requires a TTY; use +no-tui for batch output or -r for file replay"
                .into(),
        ))
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = interfaces;
        let _ = options;
        let _ = use_tui;
        Err(PipelineError::Config(
            "flux watch: live capture requires Linux (omit -i to list all up interfaces, \
             +exclude-iface, multi-listener capture); use -r for replay on this host"
                .into(),
        ))
    }
}

#[cfg(target_os = "linux")]
fn run_live_tui(
    source: live_capture::LivePacketSource,
    options: FluxOptions,
    listeners: Vec<crate::capture::ListenerSpec>,
    session_notices: SessionNotices,
    events: &mut Option<crate::events::EventsSession>,
) -> Result<(), PipelineError> {
    #[cfg(feature = "tui")]
    {
        tui::run_live(source, options, listeners, session_notices, events).map_err(|e| match e {
            tui::TuiError::Live(l) => PipelineError::Live(l),
            tui::TuiError::Io(io) => PipelineError::Config(io.to_string()),
            tui::TuiError::Options(o) => PipelineError::Options(o),
        })
    }
    #[cfg(not(feature = "tui"))]
    {
        let _ = (source, options);
        Err(PipelineError::Config("TUI disabled".into()))
    }
}
