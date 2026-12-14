//! Headless live capture: batch tables on stdout (+no-tui), for labs and scripting.

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::capture::{ListenerSpec, parse_l3};
use crate::filter::NoopResolver;
use crate::flow::packet_fingerprint;
use crate::options::FluxOptions;
use crate::scale::OverlapTracker;
use crate::view::{TableDisplay, format_batch_tables};

use super::PipelineError;
use super::live_capture::LivePacketSource;
use super::live_ingest::LivePipeline;
use super::notices::SessionNotices;
use super::stats::{StatusBar, StatusLine, WatchInput};

static LIVE_BATCH_STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn live_batch_on_signal(_: libc::c_int) {
    LIVE_BATCH_STOP.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    LIVE_BATCH_STOP.store(false, Ordering::SeqCst);
    unsafe {
        libc::signal(libc::SIGTERM, live_batch_on_signal as *const () as usize);
        libc::signal(libc::SIGINT, live_batch_on_signal as *const () as usize);
    }
}

pub fn run_live_batch(
    mut source: LivePacketSource,
    options: FluxOptions,
    listeners: Vec<ListenerSpec>,
    session_notices: SessionNotices,
    events: &mut Option<crate::events::EventsSession>,
) -> Result<(), PipelineError> {
    let _ = session_notices;
    install_signal_handlers();
    let started = Instant::now();
    let filter = options.compile_filter(&NoopResolver)?;
    let enrich_hub = options.build_enrich_hub()?;
    options
        .enrichment_notices(enrich_hub.as_ref())
        .emit_stderr();
    let eval_ctx = options.build_eval_context(&NoopResolver, Some(enrich_hub.clone()));
    let mut agg = crate::window::Aggregator::new(
        options.window.clone(),
        options.late_grace,
        options.late_policy,
        filter,
        eval_ctx,
    );
    let mut pipeline = LivePipeline::new(&options, Default::default(), &listeners);
    let mut overlap = OverlapTracker::default();
    let interval = options.events_interval();
    let mut ticker = crate::events::LiveSnapshotTicker::new(interval);

    while !LIVE_BATCH_STOP.load(Ordering::SeqCst) {
        source.drain(512, |pkt| {
            if let Ok(l3) = parse_l3(&pkt, options.family, &options.dns_ports) {
                let fp = packet_fingerprint(&pkt, &l3);
                overlap.observe(fp, pkt.iface.as_str());
            }
            pipeline.process_packet(&mut agg, &pkt, &options);
        });

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        agg.tick(now);
        pipeline.drain_flow_timeouts(&mut agg, now);

        if events.is_some() && ticker.due() {
            let snap = agg.snapshot();
            let status = live_status(
                &listeners, &options, &agg, &pipeline, &snap, started, &overlap,
            );
            let estimated = snap.total_messages;
            if let Some(session) = events.as_mut() {
                session
                    .write_live_snapshot(
                        &options,
                        &agg,
                        &status,
                        Some(&pipeline.ingest_overload.state),
                        estimated,
                        interval.as_secs_f64().max(0.001),
                        Some(agg.now_sec),
                        agg.counters.late_records,
                    )
                    .map_err(|e| PipelineError::Config(e.to_string()))?;
            }
        }

        std::thread::sleep(Duration::from_millis(5));
    }

    let snap = agg.snapshot();
    let display = TableDisplay {
        rate_mode: options.rate_mode,
        view_sort: options.view_sort,
        window: options.window.clone(),
        effective_window_secs: snap.effective_window_secs,
        counted_span_secs: snap.counted_span_secs,
        tick_prev: None,
        tick_interval_secs: 1.0,
        replay_wall_secs: Some(started.elapsed().as_secs_f64().max(0.001)),
    };
    let body = format_batch_tables(
        &snap.counts,
        &options.batch_views,
        options.batch_limit,
        snap.total_messages,
        options.key_cap,
        options.ede_show_no_ede,
        options.enrich_show_unknown,
        None,
        &display,
    );

    let status = StatusBar {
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
        elapsed_secs: Some(started.elapsed().as_secs_f32()),
        overload: Some(pipeline.ingest_overload.state.clone()),
        listener_stats: overlap.format_listener_lines(),
        hints: Vec::new(),
        enrichment_misses: snap.counts.enrichment_misses,
    };

    if !options.events_to_stdout() {
        print!("{body}{}", status.format());
        let _ = std::io::stdout().flush();
    }
    if let Some(session) = events.as_mut() {
        session
            .write_live_snapshot(
                &options,
                &agg,
                &status,
                Some(&pipeline.ingest_overload.state),
                snap.total_messages,
                interval.as_secs_f64().max(0.001),
                Some(agg.now_sec),
                agg.counters.late_records,
            )
            .map_err(|e| PipelineError::Config(e.to_string()))?;
        session
            .write_complete(
                crate::events::CompleteReason::Interrupted,
                &crate::events::RunTotals {
                    messages_counted: snap.total_messages,
                    packets: agg.counters.packets,
                    wall_elapsed_secs: Some(started.elapsed().as_secs_f64()),
                },
            )
            .map_err(|e| PipelineError::Config(e.to_string()))?;
    }
    enrich_hub.shutdown();
    Ok(())
}

fn live_status(
    listeners: &[ListenerSpec],
    options: &FluxOptions,
    agg: &crate::window::Aggregator,
    pipeline: &LivePipeline,
    snap: &crate::window::WindowTotals,
    started: Instant,
    overlap: &OverlapTracker,
) -> StatusBar {
    StatusBar {
        input: WatchInput::Live {
            interfaces: listeners.iter().map(|l| l.iface.clone()).collect(),
        },
        window: options.window.clone(),
        effective_window_secs: pipeline
            .ingest_overload
            .state
            .effective_window_secs
            .or(snap.effective_window_secs),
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
        elapsed_secs: Some(started.elapsed().as_secs_f32()),
        overload: Some(pipeline.ingest_overload.state.clone()),
        listener_stats: overlap.format_listener_lines(),
        hints: Vec::new(),
        enrichment_misses: snap.counts.enrichment_misses,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stop_flag_defaults_false() {
        LIVE_BATCH_STOP.store(false, Ordering::SeqCst);
        assert!(!LIVE_BATCH_STOP.load(Ordering::SeqCst));
    }
}
