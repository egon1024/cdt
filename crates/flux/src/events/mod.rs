mod path_safety;
mod sink;

pub use path_safety::replay_events_same_path;

pub use sink::{FileSink, Sink, StdoutSink};

use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::options::{EventsMode, FluxOptions, WindowMode};
use crate::pipeline::StatusBar;
use crate::scale::overload::OverloadState;
use crate::view::{BatchViewRow, TableDisplay, batch_view_rows};
use crate::window::Aggregator;

use sink::FileSink as EventsFileSink;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompleteReason {
    Eof,
    Interrupted,
}

impl CompleteReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::Eof => "eof",
            Self::Interrupted => "interrupted",
        }
    }
}

/// Opens an events session when `+events` is active; validates paths early.
pub fn open_session(options: &FluxOptions) -> Result<Option<EventsSession>, EventsOpenError> {
    if !options.events_active() {
        return Ok(None);
    }
    let sink: Box<dyn Sink> = match &options.events {
        EventsMode::Off => return Ok(None),
        EventsMode::Stdout => Box::new(StdoutSink),
        EventsMode::File(path) => {
            Box::new(
                EventsFileSink::create(path).map_err(|e| EventsOpenError::Path {
                    path: path.clone(),
                    detail: e,
                })?,
            )
        }
    };
    let interval = options.events_interval();
    Ok(Some(EventsSession::new(sink, interval)))
}

#[derive(Debug, thiserror::Error)]
pub enum EventsOpenError {
    #[error("cannot open events file {path}: {detail}")]
    Path {
        path: String,
        detail: std::io::Error,
    },

    #[error(transparent)]
    Io(#[from] std::io::Error),
}

pub struct EventsSession {
    sink: Box<dyn Sink>,
    seq: u64,
    snapshot_count: u64,
    tick_prev: HashMap<String, HashMap<String, u64>>,
    last_snapshot_capture_ts: Option<u64>,
    interval: Duration,
}

impl EventsSession {
    pub fn new(sink: Box<dyn Sink>, interval: Duration) -> Self {
        Self {
            sink,
            seq: 0,
            snapshot_count: 0,
            tick_prev: HashMap::new(),
            last_snapshot_capture_ts: None,
            interval,
        }
    }

    pub fn interval(&self) -> Duration {
        self.interval
    }

    pub fn snapshot_count(&self) -> u64 {
        self.snapshot_count
    }

    /// Live / generic wall-clock snapshot (heartbeat when idle).
    #[allow(clippy::too_many_arguments)]
    pub fn write_live_snapshot(
        &mut self,
        options: &FluxOptions,
        agg: &Aggregator,
        status: &StatusBar,
        overload: Option<&OverloadState>,
        estimated_total: u64,
        tick_interval_secs: f64,
        ts_capture_sec: Option<u64>,
        late_records: u64,
    ) -> Result<(), std::io::Error> {
        let ts = ts_capture_sec
            .map(capture_ts_rfc3339)
            .unwrap_or_else(wall_ts_rfc3339);
        self.write_snapshot_inner(
            options,
            &agg.snapshot(),
            status,
            overload,
            estimated_total,
            tick_interval_secs,
            &ts,
            agg.capture_bounds_sec(),
            late_records,
        )
    }

    /// Replay snapshot at a capture-time boundary.
    #[allow(clippy::too_many_arguments)]
    pub fn write_replay_snapshot(
        &mut self,
        options: &FluxOptions,
        snap: &crate::window::WindowTotals,
        status: &StatusBar,
        overload: Option<&OverloadState>,
        estimated_total: u64,
        tick_interval_secs: f64,
        capture_ts_sec: u64,
        bounds: (Option<u64>, Option<u64>),
        late_records: u64,
    ) -> Result<(), std::io::Error> {
        let ts = capture_ts_rfc3339(capture_ts_sec);
        self.write_snapshot_inner(
            options,
            snap,
            status,
            overload,
            estimated_total,
            tick_interval_secs,
            &ts,
            bounds,
            late_records,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn write_snapshot_inner(
        &mut self,
        options: &FluxOptions,
        snap: &crate::window::WindowTotals,
        status: &StatusBar,
        overload: Option<&OverloadState>,
        estimated_total: u64,
        tick_interval_secs: f64,
        ts: &str,
        bounds: (Option<u64>, Option<u64>),
        late_records: u64,
    ) -> Result<(), std::io::Error> {
        self.seq += 1;
        self.snapshot_count += 1;
        let seq = self.seq;
        let display = TableDisplay {
            rate_mode: options.rate_mode,
            view_sort: options.view_sort,
            window: options.window.clone(),
            effective_window_secs: overload
                .and_then(|o| o.effective_window_secs)
                .or(snap.effective_window_secs),
            counted_span_secs: snap.counted_span_secs,
            tick_prev: None,
            tick_interval_secs,
            replay_wall_secs: None,
        };

        for view in &options.batch_views {
            let slug = view.events_slug();
            let prev = self.tick_prev.get(&slug).cloned();
            let mut display = display.clone();
            display.tick_prev = prev;
            let rows = batch_view_rows(
                &snap.counts,
                view,
                options.batch_limit,
                estimated_total,
                options.key_cap,
                options.ede_show_no_ede,
                options.enrich_show_unknown,
                &display,
            );
            let tick_map: HashMap<String, u64> =
                rows.iter().map(|r| (r.key.clone(), r.count)).collect();
            self.tick_prev.insert(slug.clone(), tick_map);

            let line = json!({
                "event": "view",
                "seq": seq,
                "ts": ts,
                "view": slug,
                "rows": rows_to_json(&rows),
            });
            self.emit(&line)?;
        }

        let summary = summary_json(
            options,
            snap,
            status,
            overload,
            estimated_total,
            bounds,
            late_records,
        );
        let mut summary_obj = summary;
        if let Value::Object(ref mut map) = summary_obj {
            map.insert("event".into(), json!("summary"));
            map.insert("seq".into(), json!(seq));
            map.insert("ts".into(), json!(ts));
        }
        self.emit(&summary_obj)?;
        if let Some(sec) = parse_capture_sec_from_rfc3339(ts) {
            self.last_snapshot_capture_ts = Some(sec);
        }
        Ok(())
    }

    pub fn write_complete(
        &mut self,
        reason: CompleteReason,
        run_totals: &RunTotals,
    ) -> Result<(), std::io::Error> {
        let line = json!({
            "event": "complete",
            "reason": reason.as_str(),
            "snapshots": self.snapshot_count,
            "messages_counted": run_totals.messages_counted,
            "packets": run_totals.packets,
            "wall_elapsed_secs": run_totals.wall_elapsed_secs,
        });
        self.emit(&line)?;
        self.sink.flush()
    }

    fn emit(&mut self, value: &Value) -> Result<(), std::io::Error> {
        let line = serde_json::to_string(value).expect("json");
        self.sink.write_line(&line)
    }

    pub fn last_snapshot_capture_ts(&self) -> Option<u64> {
        self.last_snapshot_capture_ts
    }
}

#[derive(Debug, Clone, Default)]
pub struct RunTotals {
    pub messages_counted: u64,
    pub packets: u64,
    pub wall_elapsed_secs: Option<f64>,
}

fn rows_to_json(rows: &[BatchViewRow]) -> Vec<Value> {
    rows.iter()
        .map(|r| {
            if let Some(lat) = &r.latency {
                json!({
                    "key": r.key,
                    "count": r.count,
                    "share_pct": r.share_pct,
                    "rate": r.rate,
                    "p50_ms": lat.p50_ms,
                    "p95_ms": lat.p95_ms,
                    "p99_ms": lat.p99_ms,
                    "max_ms": lat.max_ms,
                    "unanswered": lat.unanswered,
                })
            } else {
                json!({
                    "key": r.key,
                    "count": r.count,
                    "share_pct": r.share_pct,
                    "rate": r.rate,
                })
            }
        })
        .collect()
}

fn summary_json(
    options: &FluxOptions,
    snap: &crate::window::WindowTotals,
    status: &StatusBar,
    overload: Option<&OverloadState>,
    estimated_total: u64,
    bounds: (Option<u64>, Option<u64>),
    late_records: u64,
) -> Value {
    let (window_start, window_end) = bounds;
    let configured_window_secs = match &options.window {
        WindowMode::All => Value::Null,
        WindowMode::Seconds(s) => json!(*s),
    };
    let effective_window_secs = overload
        .and_then(|o| o.effective_window_secs)
        .or(snap.effective_window_secs);
    let flow = &status.flow;
    let mut overload_obj = json!({
        "active": overload.map(|o| o.active).unwrap_or(false),
        "policy": overload.map(|o| overload_policy_label(o.policy)),
        "refused": overload.map(|o| o.refused).unwrap_or(0),
        "compacted_slices": overload.map(|o| o.compacted_slices).unwrap_or(0),
        "estimate_marker": overload.map(|o| o.estimate_marker).unwrap_or(false),
    });
    if let Some(eff) = effective_window_secs {
        overload_obj["effective_window_secs"] = json!(eff);
    }

    json!({
        "window_start": window_start,
        "window_end": window_end,
        "configured_window_secs": configured_window_secs,
        "effective_window_secs": effective_window_secs,
        "counted_in_window": estimated_total,
        "match_matched": snap.match_stats.matched,
        "match_observed": snap.match_stats.total_observed,
        "filter": status.filter.label,
        "filter_qr": status.filter.qr.as_str(),
        "packets": status.counters.packets,
        "capture_drops": status.counters.drops,
        "listener_frames": status.counters.listener_frames,
        "parse_busy_pct": status.counters.parse_busy_pct,
        "queue_depth": status.counters.queue_depth,
        "late_records": late_records,
        "malformed": snap.counts.malformed,
        "flow": {
            "fragmented_unparsed": flow.fragmented_unparsed,
            "defrag_abandoned": flow.defrag_abandoned,
            "tcp_unparsed": flow.tcp_unparsed,
            "tcp_conn_limit": flow.tcp_conn_limit,
            "tcp_buffer_limit": flow.tcp_buffer_limit,
            "tcp_idle_evicted": flow.tcp_idle_evicted,
            "tcp_resync_failed": flow.tcp_resync_failed,
            "pairing_evicted": flow.pairing_evicted,
            "dedup_removals": flow.dedup_removals,
        },
        "overload": overload_obj,
        "listener_stats": status.listener_stats,
        "pairing_enabled": status.pairing_enabled,
    })
}

pub fn capture_ts_rfc3339(capture_sec: u64) -> String {
    OffsetDateTime::from_unix_timestamp(capture_sec as i64)
        .map(|dt| dt.format(&Rfc3339).unwrap_or_default())
        .unwrap_or_else(|_| wall_ts_rfc3339())
}

pub fn wall_ts_rfc3339() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    OffsetDateTime::from_unix_timestamp(now.as_secs() as i64)
        .map(|dt| dt.format(&Rfc3339).unwrap_or_default())
        .unwrap_or_default()
}

fn overload_policy_label(policy: crate::scale::overload::OverloadPolicy) -> &'static str {
    match policy {
        crate::scale::overload::OverloadPolicy::Shrink => "shrink",
        crate::scale::overload::OverloadPolicy::Drop => "drop",
        crate::scale::overload::OverloadPolicy::Sample => "sample",
        crate::scale::overload::OverloadPolicy::Compact => "compact",
    }
}

fn parse_capture_sec_from_rfc3339(ts: &str) -> Option<u64> {
    OffsetDateTime::parse(ts, &Rfc3339)
        .ok()
        .map(|dt| dt.unix_timestamp() as u64)
}

/// Capture-time boundaries for replay `+events-interval`.
#[derive(Debug)]
pub struct ReplayBoundaryScheduler {
    interval_secs: u64,
    anchor: Option<u64>,
    next_boundary: Option<u64>,
    pub(crate) packets_in_interval: bool,
}

impl ReplayBoundaryScheduler {
    pub fn new(interval_secs: u64) -> Self {
        Self {
            interval_secs: interval_secs.max(1),
            anchor: None,
            next_boundary: None,
            packets_in_interval: false,
        }
    }

    pub fn on_packet(&mut self, capture_sec: u64) -> Vec<u64> {
        if self.anchor.is_none() {
            self.anchor = Some(capture_sec);
            self.next_boundary = Some(capture_sec.saturating_add(self.interval_secs));
            self.packets_in_interval = true;
            return Vec::new();
        }
        self.packets_in_interval = true;
        let mut emitted = Vec::new();
        while let Some(boundary) = self.next_boundary {
            if capture_sec < boundary {
                break;
            }
            if self.packets_in_interval {
                emitted.push(boundary);
            }
            self.packets_in_interval = false;
            self.next_boundary = Some(boundary.saturating_add(self.interval_secs));
        }
        emitted
    }
}

/// Wall-clock cadence for live snapshots.
pub struct LiveSnapshotTicker {
    interval: Duration,
    last_emit: std::time::Instant,
}

impl LiveSnapshotTicker {
    pub fn new(interval: Duration) -> Self {
        Self {
            interval,
            last_emit: std::time::Instant::now(),
        }
    }

    pub fn due(&mut self) -> bool {
        if self.last_emit.elapsed() >= self.interval {
            self.last_emit = std::time::Instant::now();
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_scheduler_emits_on_boundary() {
        let mut s = ReplayBoundaryScheduler::new(1000);
        assert!(s.on_packet(100).is_empty());
        let b = s.on_packet(1100);
        assert_eq!(b, vec![1100]);
    }

    #[test]
    fn replay_scheduler_skips_empty_interval() {
        let mut s = ReplayBoundaryScheduler::new(1000);
        s.on_packet(100);
        let b = s.on_packet(2500);
        assert_eq!(b, vec![1100]);
    }
}
