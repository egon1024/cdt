#![cfg(all(target_os = "linux", feature = "tui"))]

use std::collections::HashMap;
use std::io::{self, Write};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::options::WindowMode;

use crossterm::ExecutableCommand;
use crossterm::event::{
    self, Event, KeyboardEnhancementFlags, PopKeyboardEnhancementFlags,
    PushKeyboardEnhancementFlags,
};
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
    supports_keyboard_enhancement,
};
use ratatui::prelude::*;
use ratatui::widgets::{Block, Borders, Paragraph};
use thiserror::Error;

use crate::capture::{ListenerSpec, parse_l3};
use crate::flow::packet_fingerprint;
use crate::scale::OverlapTracker;

use super::live_capture::LivePacketSource;
use crate::enrich::EnrichHub;
use crate::filter::NoopResolver;
use crate::options::{FluxOptions, RateMode, ViewId, ViewSort};
use crate::scale::hints::{HintEngine, ListenerMeasurements};
use crate::view::{
    TableDisplay, format_batch_tables, format_live_view_notice, live_view_population_notice,
    rows_for_view,
};
use crate::window::Aggregator;

use super::live_ingest::LivePipeline;
use super::notices::SessionNotices;
use super::stats::{StatusBar, StatusLine, TUI_FOOTER_HINTS, WatchInput};
use crate::scale::priority::{ThreadRole, apply_thread_priority};

use super::tui_modal::{LiveTuiScrollContext, Modal, handle_key, render_modal};

/// Per-loop packet budget; drained in smaller chunks so keys are handled between batches.
const CAPTURE_DRAIN_BUDGET: u64 = 8_192;
const CAPTURE_DRAIN_CHUNK: u64 = 16;
/// Block waiting for input; kept short so Esc feels immediate (especially with a modal open).
const EVENT_WAIT_BUSY_MS: u64 = 4;
const EVENT_WAIT_IDLE_MS: u64 = 12;

#[derive(Default)]
struct DrawCache {
    main_text: String,
    title: String,
}

impl DrawCache {
    fn is_valid(&self) -> bool {
        !self.main_text.is_empty()
    }
}

/// Cached `format_batch_tables` output so view/level keys (1–9, s, d, …) repaint without refiltering.
#[derive(Default)]
struct ViewFormatCache {
    entries: HashMap<ViewFormatKey, String>,
}

#[derive(Hash, PartialEq, Eq)]
struct ViewFormatKey {
    view: ViewId,
    width: u16,
    packets: u64,
    filter_generation: u64,
    smart: bool,
    rate_mode: RateMode,
    view_sort: ViewSort,
    tick_frame: u64,
    enrich_show_unknown: bool,
    ede_show_no_ede: bool,
}

/// Per-view counts from the previous TUI refresh (tick QPS).
struct TickRateTracker {
    view: ViewId,
    prev: HashMap<String, u64>,
    frame: u64,
}

impl Default for TickRateTracker {
    fn default() -> Self {
        Self {
            view: ViewId::Sources,
            prev: HashMap::new(),
            frame: 0,
        }
    }
}

impl TickRateTracker {
    fn prev_for(
        &mut self,
        view: ViewId,
        total_packets: u64,
        show_no_ede: bool,
        show_enrich_unknown: bool,
        counts: &crate::view::ViewCounts,
    ) -> Option<HashMap<String, u64>> {
        if self.view != view || self.prev.is_empty() {
            self.prev = rows_for_view(counts, &view, show_no_ede, show_enrich_unknown)
                .into_iter()
                .collect();
            self.view = view;
            self.frame = total_packets;
            return None;
        }
        let prior = self.prev.clone();
        self.prev = rows_for_view(counts, &view, show_no_ede, show_enrich_unknown)
            .into_iter()
            .collect();
        self.frame = total_packets;
        Some(prior)
    }
}

impl ViewFormatCache {
    fn format(&mut self, key: ViewFormatKey, build: impl FnOnce() -> String) -> String {
        if let Some(hit) = self.entries.get(&key) {
            return hit.clone();
        }
        let text = build();
        if self.entries.len() > 24 {
            self.entries.clear();
        }
        self.entries.insert(key, text.clone());
        text
    }

    fn invalidate_all(&mut self) {
        self.entries.clear();
    }
}

fn listener_iface_label(spec: &ListenerSpec) -> String {
    if spec.capture_threads > 1 {
        format!("{}:threads={}", spec.iface, spec.capture_threads)
    } else {
        spec.iface.clone()
    }
}

fn live_interface_title(listeners: &[ListenerSpec]) -> String {
    listeners
        .iter()
        .map(listener_iface_label)
        .collect::<Vec<_>>()
        .join(",")
}

/// Keep the main TUI block title short when capturing on many interfaces.
fn live_interface_title_for_header(listeners: &[ListenerSpec], max_chars: usize) -> String {
    if listeners.is_empty() {
        return "(none)".into();
    }
    let full = live_interface_title(listeners);
    if full.chars().count() <= max_chars {
        return full;
    }
    let total = listeners.len();
    let mut shown = 0usize;
    let mut out = String::new();
    for spec in listeners {
        let part = listener_iface_label(spec);
        let sep = if out.is_empty() { "" } else { "," };
        let next = format!("{out}{sep}{part}");
        let remaining = total - shown - 1;
        let suffix = if remaining > 0 {
            format!("… (+{remaining})")
        } else {
            String::new()
        };
        let need = next.chars().count() + suffix.chars().count();
        if need > max_chars && !out.is_empty() {
            break;
        }
        if need > max_chars {
            let suffix = format!("… (+{total})");
            let budget = max_chars.saturating_sub(suffix.chars().count());
            return format!("{}{suffix}", truncate_chars_end(&part, budget));
        }
        out = next;
        shown += 1;
    }
    let remaining = total.saturating_sub(shown);
    if remaining > 0 {
        out.push_str(&format!("… (+{remaining})"));
    }
    out
}

fn truncate_chars_end(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return "…".into();
    }
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    if max_chars == 1 {
        return "…".into();
    }
    let take = max_chars - 1;
    format!("{}…", s.chars().take(take).collect::<String>())
}

fn header_iface_char_budget(term_width: u16, smart_tag: &str) -> usize {
    const PREFIX: &str = "flux watch ";
    const MIN_IFACE_CHARS: usize = 20;
    let fixed = PREFIX.chars().count()
        + smart_tag.chars().count()
        + 4; // block border / padding
    (term_width as usize).saturating_sub(fixed).max(MIN_IFACE_CHARS)
}

fn listener_measurements(
    listeners: &[ListenerSpec],
    tick_frames: &HashMap<String, u64>,
    live_stats: &super::live_capture::PerListenerLiveStats,
    refresh: Duration,
) -> Vec<ListenerMeasurements> {
    let secs = refresh.as_secs_f64().max(0.001);
    listeners
        .iter()
        .map(|l| {
            let iface = l.iface.clone();
            let rate = tick_frames.get(&iface).copied().unwrap_or(0) as f64 / secs;
            ListenerMeasurements {
                iface,
                rate_pps: rate,
                drops: live_stats.drops.get(&l.iface).copied().unwrap_or(0),
                capture_threads: l.capture_threads,
                capture_busy_pct: 0,
                capture_queue: 0,
            }
        })
        .collect()
}

fn effective_window_secs(window: &WindowMode) -> Option<u64> {
    match window {
        WindowMode::All => None,
        WindowMode::Seconds(s) => Some(*s),
    }
}

#[derive(Debug, Error)]
pub enum TuiError {
    #[error(transparent)]
    Io(#[from] io::Error),

    #[error(transparent)]
    Live(#[from] crate::capture::LiveCaptureError),

    #[error(transparent)]
    Options(#[from] crate::options::OptionsError),
}

pub fn run_live(
    mut source: LivePacketSource,
    mut options: FluxOptions,
    listeners: Vec<ListenerSpec>,
    mut session_notices: SessionNotices,
    events: &mut Option<crate::events::EventsSession>,
) -> Result<(), TuiError> {
    apply_thread_priority(ThreadRole::Tui);
    let iface_title = live_interface_title(&listeners);
    let capture_threads: u32 = listeners.iter().map(|l| l.capture_threads).sum();
    let fanout_group = listeners.iter().find_map(|l| source.fanout_group(&l.iface));
    let mut overlap = OverlapTracker::default();
    let filter = options.compile_filter(&NoopResolver)?;
    let enrich_hub = options.build_enrich_hub()?;
    let enrichment_notices = options.enrichment_notices(enrich_hub.as_ref());
    enrichment_notices.emit_stderr();
    let auto_open_notices = !session_notices.is_empty();
    for line in enrichment_notices.lines() {
        session_notices.push_line(line);
    }
    let eval_ctx = options.build_eval_context(&NoopResolver, Some(enrich_hub.clone()));
    let mut agg = Aggregator::new(
        options.window.clone(),
        options.late_grace,
        options.late_policy,
        filter,
        eval_ctx,
    );
    let mut pipeline = LivePipeline::new(&options, session_notices, &listeners);
    let hint_engine = HintEngine::new();
    let refresh = Duration::from_secs_f64(1.0 / options.tui_hz.max(1) as f64);

    let mut stdout = io::stdout();
    enable_raw_mode()?;
    // Lone Esc shares bytes with arrow/alt CSI sequences; the kitty keyboard protocol reports
    // Esc without the terminal's disambiguation wait (see crossterm PR / Kitty docs).
    let keyboard_enhanced = matches!(supports_keyboard_enhancement(), Ok(true));
    if keyboard_enhanced {
        stdout.execute(PushKeyboardEnhancementFlags(
            KeyboardEnhancementFlags::DISAMBIGUATE_ESCAPE_CODES,
        ))?;
    }
    stdout.execute(EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut term = Terminal::new(backend)?;
    let mut view = options
        .batch_views
        .first()
        .cloned()
        .unwrap_or(ViewId::Sources);
    agg.eval_ctx.enrich_needs = options.enrichment_requirements_for(Some(&view));
    let mut modal = if auto_open_notices {
        Modal::Notices { scroll: 0 }
    } else {
        Modal::None
    };
    let start = Instant::now();
    let mut last_draw = Instant::now();
    let mut frames_since_draw: u64 = 0;
    let mut force_redraw = true;
    let mut draw_cache = DrawCache::default();
    let mut view_format_cache = ViewFormatCache::default();
    let mut tick_rate = TickRateTracker::default();
    let mut overlay_dismiss_redraw = false;
    let events_interval = options.events_interval();
    let mut events_ticker = crate::events::LiveSnapshotTicker::new(events_interval);

    'live: loop {
        if drain_events(
            &mut modal,
            &mut view,
            &mut agg,
            &mut pipeline,
            &mut options,
            &mut force_redraw,
            &mut overlay_dismiss_redraw,
            &mut view_format_cache,
            &mut tick_rate,
            &listeners,
            &iface_title,
            capture_threads,
            fanout_group,
            &overlap,
            &mut source,
            refresh,
            &hint_engine,
            start,
            frames_since_draw,
        )? {
            break 'live;
        }
        if maybe_redraw(
            force_redraw,
            overlay_dismiss_redraw,
            &mut term,
            &listeners,
            &iface_title,
            capture_threads,
            fanout_group,
            &overlap,
            &mut source,
            &agg,
            &pipeline,
            &options,
            &hint_engine,
            &view,
            &mut modal,
            start,
            refresh,
            &mut frames_since_draw,
            &mut last_draw,
            &mut draw_cache,
            &mut view_format_cache,
            &mut tick_rate,
        )? {
            force_redraw = false;
            overlay_dismiss_redraw = false;
        }

        if events.is_some() && events_ticker.due() {
            emit_live_events_snapshot(
                events,
                &options,
                &agg,
                &pipeline,
                &listeners,
                &overlap,
                start,
                events_interval,
            )?;
        }

        let mut drained_this_turn = 0u64;
        while drained_this_turn < CAPTURE_DRAIN_BUDGET {
            let chunk = drain_capture(
                &mut source,
                &mut overlap,
                &mut agg,
                &mut pipeline,
                &options,
                CAPTURE_DRAIN_CHUNK,
            );
            if chunk == 0 {
                break;
            }
            drained_this_turn += chunk;
            frames_since_draw += chunk;

            if drain_events(
                &mut modal,
                &mut view,
                &mut agg,
                &mut pipeline,
                &mut options,
                &mut force_redraw,
                &mut overlay_dismiss_redraw,
                &mut view_format_cache,
                &mut tick_rate,
                &listeners,
                &iface_title,
                capture_threads,
                fanout_group,
                &overlap,
                &mut source,
                refresh,
                &hint_engine,
                start,
                frames_since_draw,
            )? {
                break 'live;
            }
            if maybe_redraw(
                force_redraw,
                overlay_dismiss_redraw,
                &mut term,
                &listeners,
                &iface_title,
                capture_threads,
                fanout_group,
                &overlap,
                &mut source,
                &agg,
                &pipeline,
                &options,
                &hint_engine,
                &view,
                &mut modal,
                start,
                refresh,
                &mut frames_since_draw,
                &mut last_draw,
                &mut draw_cache,
                &mut view_format_cache,
                &mut tick_rate,
            )? {
                force_redraw = false;
                overlay_dismiss_redraw = false;
            }
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        agg.tick(now);
        pipeline.drain_flow_timeouts(&mut agg, now);
        if push_enrich_reload_notices(&enrich_hub, &mut pipeline.session_notices) {
            force_redraw = true;
        }

        if drain_events(
            &mut modal,
            &mut view,
            &mut agg,
            &mut pipeline,
            &mut options,
            &mut force_redraw,
            &mut overlay_dismiss_redraw,
            &mut view_format_cache,
            &mut tick_rate,
            &listeners,
            &iface_title,
            capture_threads,
            fanout_group,
            &overlap,
            &mut source,
            refresh,
            &hint_engine,
            start,
            frames_since_draw,
        )? {
            break 'live;
        }
        if maybe_redraw(
            force_redraw,
            overlay_dismiss_redraw,
            &mut term,
            &listeners,
            &iface_title,
            capture_threads,
            fanout_group,
            &overlap,
            &mut source,
            &agg,
            &pipeline,
            &options,
            &hint_engine,
            &view,
            &mut modal,
            start,
            refresh,
            &mut frames_since_draw,
            &mut last_draw,
            &mut draw_cache,
            &mut view_format_cache,
            &mut tick_rate,
        )? {
            force_redraw = false;
            overlay_dismiss_redraw = false;
        }

        if last_draw.elapsed() >= refresh {
            draw_live_frame(
                &mut term,
                &listeners,
                &iface_title,
                capture_threads,
                fanout_group,
                &overlap,
                &mut source,
                &agg,
                &pipeline,
                &options,
                &hint_engine,
                &view,
                &mut modal,
                start,
                refresh,
                &mut frames_since_draw,
                &mut draw_cache,
                &mut view_format_cache,
                &mut tick_rate,
            )?;
            last_draw = Instant::now();
        }

        let wait_ms = if modal.is_open() || drained_this_turn == 0 {
            EVENT_WAIT_BUSY_MS
        } else {
            EVENT_WAIT_IDLE_MS
        };
        if wait_for_event(Duration::from_millis(wait_ms))?
            && drain_events(
                &mut modal,
                &mut view,
                &mut agg,
                &mut pipeline,
                &mut options,
                &mut force_redraw,
                &mut overlay_dismiss_redraw,
                &mut view_format_cache,
                &mut tick_rate,
                &listeners,
                &iface_title,
                capture_threads,
                fanout_group,
                &overlap,
                &mut source,
                refresh,
                &hint_engine,
                start,
                frames_since_draw,
            )?
        {
            break 'live;
        }
        if maybe_redraw(
            force_redraw,
            overlay_dismiss_redraw,
            &mut term,
            &listeners,
            &iface_title,
            capture_threads,
            fanout_group,
            &overlap,
            &mut source,
            &agg,
            &pipeline,
            &options,
            &hint_engine,
            &view,
            &mut modal,
            start,
            refresh,
            &mut frames_since_draw,
            &mut last_draw,
            &mut draw_cache,
            &mut view_format_cache,
            &mut tick_rate,
        )? {
            force_redraw = false;
        }
    }
    if keyboard_enhanced {
        let _ = term.backend_mut().execute(PopKeyboardEnhancementFlags);
    }
    disable_raw_mode()?;
    term.backend_mut().execute(LeaveAlternateScreen)?;
    if let Some(session) = events.as_mut() {
        let snap = agg.snapshot();
        let status = live_tui_status(
            &listeners, &options, &agg, &pipeline, &snap, start, &overlap,
        );
        session
            .write_live_snapshot(
                &options,
                &agg,
                &status,
                None,
                snap.total_messages,
                events_interval.as_secs_f64().max(0.001),
                Some(agg.now_sec),
                agg.counters.late_records,
            )
            .map_err(TuiError::Io)?;
        session
            .write_complete(
                crate::events::CompleteReason::Interrupted,
                &crate::events::RunTotals {
                    messages_counted: snap.total_messages,
                    packets: agg.counters.packets,
                    wall_elapsed_secs: Some(start.elapsed().as_secs_f64()),
                },
            )
            .map_err(TuiError::Io)?;
    }
    enrich_hub.shutdown();
    Ok(())
}

fn live_tui_status(
    listeners: &[ListenerSpec],
    options: &FluxOptions,
    agg: &Aggregator,
    pipeline: &LivePipeline,
    snap: &crate::window::WindowTotals,
    start: Instant,
    overlap: &OverlapTracker,
) -> StatusBar {
    StatusBar {
        input: WatchInput::Live {
            interfaces: listeners.iter().map(|l| l.iface.clone()).collect(),
        },
        window: options.window.clone(),
        effective_window_secs: snap.effective_window_secs,
        filter: agg.filter.header.clone(),
        match_stats: snap.match_stats,
        counted_in_window: snap.total_messages,
        counters: StatusLine {
            packets: agg.counters.packets,
            drops: agg.counters.capture_drops,
            parse_busy_pct: pipeline.parse_busy_percent(),
            queue_depth: pipeline.queue_depth(),
            listener_frames: agg.counters.listener_packets,
            recv_frames_last_tick: None,
        },
        flow: pipeline.flow_counters(),
        pairing_enabled: options.pairing,
        elapsed_secs: Some(start.elapsed().as_secs_f32()),
        overload: None,
        listener_stats: overlap.format_listener_lines(),
        hints: Vec::new(),
        enrichment_misses: snap.counts.enrichment_misses,
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_live_events_snapshot(
    events: &mut Option<crate::events::EventsSession>,
    options: &FluxOptions,
    agg: &Aggregator,
    pipeline: &LivePipeline,
    listeners: &[ListenerSpec],
    overlap: &OverlapTracker,
    start: Instant,
    interval: Duration,
) -> Result<(), TuiError> {
    let Some(session) = events.as_mut() else {
        return Ok(());
    };
    let snap = agg.snapshot();
    let status = live_tui_status(listeners, options, agg, pipeline, &snap, start, overlap);
    session
        .write_live_snapshot(
            options,
            agg,
            &status,
            None,
            snap.total_messages,
            interval.as_secs_f64().max(0.001),
            Some(agg.now_sec),
            agg.counters.late_records,
        )
        .map_err(TuiError::Io)
}

fn push_enrich_reload_notices(hub: &EnrichHub, notices: &mut SessionNotices) -> bool {
    let mut any = false;
    for line in hub.poll_reload_notices() {
        notices.push_line(line);
        any = true;
    }
    any
}

fn wait_for_event(block: Duration) -> Result<bool, TuiError> {
    Ok(event::poll(block)?)
}

/// Non-blocking: drain every pending event from the terminal.
#[allow(clippy::too_many_arguments)]
fn drain_events(
    modal: &mut Modal,
    view: &mut ViewId,
    agg: &mut Aggregator,
    pipeline: &mut LivePipeline,
    options: &mut FluxOptions,
    force_redraw: &mut bool,
    overlay_dismiss: &mut bool,
    view_format_cache: &mut ViewFormatCache,
    tick_rate: &mut TickRateTracker,
    listeners: &[ListenerSpec],
    iface_title: &str,
    capture_threads: u32,
    fanout_group: Option<u32>,
    overlap: &OverlapTracker,
    source: &mut LivePacketSource,
    refresh: Duration,
    hint_engine: &HintEngine,
    start: Instant,
    frames_since_draw: u64,
) -> Result<bool, TuiError> {
    while event::poll(Duration::ZERO)? {
        if handle_one_event(
            modal,
            view,
            agg,
            pipeline,
            options,
            force_redraw,
            overlay_dismiss,
            view_format_cache,
            tick_rate,
            listeners,
            iface_title,
            capture_threads,
            fanout_group,
            overlap,
            source,
            refresh,
            hint_engine,
            start,
            frames_since_draw,
        )? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[allow(clippy::too_many_arguments)]
fn handle_one_event(
    modal: &mut Modal,
    view: &mut ViewId,
    agg: &mut Aggregator,
    pipeline: &mut LivePipeline,
    options: &mut FluxOptions,
    force_redraw: &mut bool,
    overlay_dismiss: &mut bool,
    view_format_cache: &mut ViewFormatCache,
    tick_rate: &mut TickRateTracker,
    listeners: &[ListenerSpec],
    iface_title: &str,
    capture_threads: u32,
    fanout_group: Option<u32>,
    overlap: &OverlapTracker,
    source: &mut LivePacketSource,
    refresh: Duration,
    hint_engine: &HintEngine,
    start: Instant,
    frames_since_draw: u64,
) -> Result<bool, TuiError> {
    match event::read()? {
        Event::Resize(_, _) => {
            *force_redraw = true;
            Ok(false)
        }
        Event::Key(key) => {
            let had_overlay = modal.is_open();
            let view_before = view.clone();
            let show_missing_before = (options.enrich_show_unknown, options.ede_show_no_ede);
            let live_stats = source.stats_snapshot();
            let mut tick_frames = HashMap::new();
            if frames_since_draw > 0 && !listeners.is_empty() {
                tick_frames.insert(listeners[0].iface.clone(), frames_since_draw);
            }
            let measurements = listener_measurements(listeners, &tick_frames, &live_stats, refresh);
            let hints =
                hint_engine.evaluate(&measurements, &pipeline.parse_measurements(), 0, None);
            let hint_lines = HintEngine::format_hints(&hints);
            let status = StatusBar {
                input: WatchInput::Live {
                    interfaces: listeners.iter().map(|l| l.iface.clone()).collect(),
                },
                window: options.window.clone(),
                effective_window_secs: effective_window_secs(&agg.window),
                filter: agg.filter.header.clone(),
                match_stats: agg.match_stats,
                counted_in_window: agg.total_in_window,
                counters: StatusLine {
                    packets: agg.counters.packets,
                    drops: agg.counters.capture_drops,
                    parse_busy_pct: pipeline.parse_busy_percent(),
                    queue_depth: pipeline.queue_depth(),
                    listener_frames: agg.counters.listener_packets,
                    recv_frames_last_tick: Some(frames_since_draw),
                },
                flow: pipeline.flow_counters(),
                pairing_enabled: options.pairing,
                elapsed_secs: Some(start.elapsed().as_secs_f32()),
                overload: None,
                listener_stats: overlap.format_listener_lines(),
                hints: hints.clone(),
                enrichment_misses: agg.window_totals.enrichment_misses,
            };
            let scroll_ctx = LiveTuiScrollContext {
                iface: iface_title,
                capture_threads,
                fanout_group,
                hint_lines: &hint_lines,
                status: &status,
            };
            let outcome = handle_key(
                modal,
                view,
                agg,
                pipeline,
                options,
                key.code,
                key.modifiers,
                Some(&scroll_ctx),
            );
            let show_missing_after = (options.enrich_show_unknown, options.ede_show_no_ede);
            if *view != view_before || show_missing_before != show_missing_after {
                view_format_cache.invalidate_all();
                tick_rate.prev.clear();
                tick_rate.view = view.clone();
                *force_redraw = true;
            }
            if outcome.quit {
                return Ok(true);
            }
            if had_overlay && !modal.is_open() && outcome.force_redraw {
                *overlay_dismiss = true;
            }
            *force_redraw |= outcome.force_redraw;
            Ok(false)
        }
        _ => Ok(false),
    }
}

fn flush_frame(term: &mut Terminal<CrosstermBackend<std::io::Stdout>>) -> Result<(), TuiError> {
    Write::flush(term.backend_mut())?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn maybe_redraw(
    force_redraw: bool,
    overlay_dismiss: bool,
    term: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    listeners: &[ListenerSpec],
    iface_title: &str,
    capture_threads: u32,
    fanout_group: Option<u32>,
    overlap: &OverlapTracker,
    source: &mut LivePacketSource,
    agg: &Aggregator,
    pipeline: &LivePipeline,
    options: &FluxOptions,
    hint_engine: &HintEngine,
    view: &ViewId,
    modal: &mut Modal,
    start: Instant,
    refresh: Duration,
    frames_since_draw: &mut u64,
    last_draw: &mut Instant,
    cache: &mut DrawCache,
    view_format_cache: &mut ViewFormatCache,
    tick_rate: &mut TickRateTracker,
) -> Result<bool, TuiError> {
    if !force_redraw {
        return Ok(false);
    }
    if overlay_dismiss
        && !modal.is_open()
        && cache.is_valid()
        && live_view_population_notice(
            view,
            agg.filter.header.qr,
            options.pairing,
            options.enrich_show_unknown || options.ede_show_no_ede,
        )
        .is_none()
    {
        draw_cached_main_frame(term, cache, pipeline)?;
    } else {
        draw_live_frame(
            term,
            listeners,
            iface_title,
            capture_threads,
            fanout_group,
            overlap,
            source,
            agg,
            pipeline,
            options,
            hint_engine,
            view,
            modal,
            start,
            refresh,
            frames_since_draw,
            cache,
            view_format_cache,
            tick_rate,
        )?;
    }
    *last_draw = Instant::now();
    Ok(true)
}

fn draw_cached_main_frame(
    term: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    cache: &DrawCache,
    pipeline: &LivePipeline,
) -> Result<(), TuiError> {
    let main_text = cache.main_text.clone();
    let title = cache.title.clone();
    let footer_line = pipeline.session_notices.tui_footer_line(TUI_FOOTER_HINTS);
    term.draw(|f| {
        f.render_widget(
            Paragraph::new(main_text).block(
                Block::default()
                    .title(title)
                    .title_bottom(footer_line)
                    .borders(Borders::ALL),
            ),
            f.area(),
        );
    })?;
    flush_frame(term)
}

#[allow(clippy::too_many_arguments)]
fn draw_live_frame(
    term: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    listeners: &[ListenerSpec],
    iface_title: &str,
    capture_threads: u32,
    fanout_group: Option<u32>,
    overlap: &OverlapTracker,
    source: &mut LivePacketSource,
    agg: &Aggregator,
    pipeline: &LivePipeline,
    options: &FluxOptions,
    hint_engine: &HintEngine,
    view: &ViewId,
    modal: &mut Modal,
    start: Instant,
    refresh: Duration,
    frames_since_draw: &mut u64,
    cache: &mut DrawCache,
    view_format_cache: &mut ViewFormatCache,
    tick_rate: &mut TickRateTracker,
) -> Result<(), TuiError> {
    let recv_last = *frames_since_draw;
    *frames_since_draw = 0;
    let tick_frames = source.take_tick_frames();
    let live_stats = source.stats_snapshot();
    let measurements = listener_measurements(listeners, &tick_frames, &live_stats, refresh);
    let hints = hint_engine.evaluate(&measurements, &pipeline.parse_measurements(), 0, None);
    let hint_lines = HintEngine::format_hints(&hints);

    let total = agg.total_in_window;
    let smart = agg.smart_qname_labels;
    let smart_tag = if smart { " smart-qname" } else { "" };
    let term_w = term.size()?.width;
    let iface_header = live_interface_title_for_header(
        listeners,
        header_iface_char_budget(term_w, smart_tag),
    );
    let title = format!("flux watch {iface_header}{smart_tag}");

    let status = StatusBar {
        input: WatchInput::Live {
            interfaces: listeners.iter().map(|l| l.iface.clone()).collect(),
        },
        window: options.window.clone(),
        effective_window_secs: effective_window_secs(&agg.window),
        filter: agg.filter.header.clone(),
        match_stats: agg.match_stats,
        counted_in_window: total,
        counters: StatusLine {
            packets: agg.counters.packets,
            drops: agg.counters.capture_drops,
            parse_busy_pct: pipeline.parse_busy_percent(),
            queue_depth: pipeline.queue_depth(),
            listener_frames: agg.counters.listener_packets,
            recv_frames_last_tick: Some(recv_last),
        },
        flow: pipeline.flow_counters(),
        pairing_enabled: options.pairing,
        elapsed_secs: Some(start.elapsed().as_secs_f32()),
        overload: None,
        listener_stats: overlap.format_listener_lines(),
        hints: hints.clone(),
        enrichment_misses: agg.window_totals.enrichment_misses,
    };

    let table_width = term.size()?.width.saturating_sub(4).max(32);
    let tick_prev = if options.rate_mode == RateMode::Tick {
        tick_rate.prev_for(
            view.clone(),
            agg.counters.packets,
            options.ede_show_no_ede,
            options.enrich_show_unknown,
            &agg.window_totals,
        )
    } else {
        None
    };
    let format_key = ViewFormatKey {
        view: view.clone(),
        width: table_width,
        packets: agg.counters.packets,
        filter_generation: agg.filter_generation,
        smart,
        rate_mode: options.rate_mode,
        view_sort: options.view_sort,
        tick_frame: tick_rate.frame,
        enrich_show_unknown: options.enrich_show_unknown,
        ede_show_no_ede: options.ede_show_no_ede,
    };
    let display = TableDisplay {
        rate_mode: options.rate_mode,
        view_sort: options.view_sort,
        window: options.window.clone(),
        effective_window_secs: effective_window_secs(&agg.window),
        counted_span_secs: agg.counted_slice_span(),
        tick_prev,
        tick_interval_secs: refresh.as_secs_f64(),
        replay_wall_secs: None,
    };
    let missing_rows = options.enrich_show_unknown || options.ede_show_no_ede;
    let main_text = if let Some(notice) =
        live_view_population_notice(view, agg.filter.header.qr, options.pairing, missing_rows)
    {
        format_live_view_notice(view, &notice, total, &display)
    } else {
        view_format_cache.format(format_key, || {
            format_batch_tables(
                &agg.window_totals,
                std::slice::from_ref(view),
                options.batch_limit,
                total,
                options.key_cap,
                options.ede_show_no_ede,
                options.enrich_show_unknown,
                Some(table_width),
                &display,
            )
        })
    };
    cache.title.clone_from(&title);
    cache.main_text.clone_from(&main_text);

    let footer_line = pipeline.session_notices.tui_footer_line(TUI_FOOTER_HINTS);
    let main_text_draw = main_text.clone();
    let title_draw = title.clone();
    term.draw(|f| {
        f.render_widget(
            Paragraph::new(main_text_draw).block(
                Block::default()
                    .title(title_draw)
                    .title_bottom(footer_line)
                    .borders(Borders::ALL),
            ),
            f.area(),
        );

        render_modal(
            f,
            modal,
            iface_title,
            capture_threads,
            fanout_group,
            pipeline,
            options,
            &hint_lines,
            smart,
            &status,
        );
    })?;
    flush_frame(term)
}

fn drain_capture(
    source: &mut LivePacketSource,
    overlap: &mut OverlapTracker,
    agg: &mut Aggregator,
    pipeline: &mut LivePipeline,
    options: &FluxOptions,
    max_packets: u64,
) -> u64 {
    source.drain(max_packets, |pkt| {
        if let Ok(l3) = parse_l3(&pkt, options.family, &options.dns_ports) {
            let fp = packet_fingerprint(&pkt, &l3);
            overlap.observe(fp, pkt.iface.as_str());
        }
        pipeline.process_packet(agg, &pkt, options);
    })
}

#[cfg(test)]
mod header_title_tests {
    use super::*;
    use crate::capture::ListenerSpec;

    fn spec(iface: &str) -> ListenerSpec {
        ListenerSpec {
            iface: iface.into(),
            capture_threads: 1,
        }
    }

    #[test]
    fn header_title_ellipsis_when_many_interfaces() {
        let listeners: Vec<_> = (0..30).map(|i| spec(&format!("eth{i}"))).collect();
        let short = live_interface_title_for_header(&listeners, 40);
        assert!(short.contains("… (+"), "{short}");
        assert!(short.chars().count() <= 40, "{short}");
    }

    #[test]
    fn header_title_keeps_short_lists() {
        let listeners = vec![spec("br0"), spec("lo")];
        let title = live_interface_title_for_header(&listeners, 80);
        assert_eq!(title, "br0,lo");
    }

    #[test]
    fn header_budget_reserves_smart_qname_tag() {
        let budget_off = header_iface_char_budget(100, "");
        let budget_on = header_iface_char_budget(100, " smart-qname");
        assert!(budget_on < budget_off);
    }
}
