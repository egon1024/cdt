use crate::options::FluxOptions;

use super::PipelineError;
use super::scaled_replay::replay_file_scaled;
use super::stats::StatusBar;

pub struct ReplayOutcome {
    pub body: String,
    pub status: StatusBar,
    pub counts: crate::view::ViewCounts,
}

pub fn replay_file(
    path: &str,
    options: &FluxOptions,
    events: &mut Option<crate::events::EventsSession>,
) -> Result<String, PipelineError> {
    let out = replay_file_scaled(path, options, events)?;
    if options.events_to_stdout() {
        return Ok(out.body);
    }
    Ok(format!("{}{}", out.body, out.status.format()))
}
