use crate::capture::{iter_packets_multi, open_packet_source, parse_l3};
use crate::events::{CompleteReason, EventsSession, ReplayBoundaryScheduler, RunTotals};
use crate::filter::NoopResolver;
use crate::flow::FlowStage;
use crate::flow::packet_fingerprint;
use crate::flow::{FlowKey, hash_to_bucket};
use crate::options::FluxOptions;
use crate::parse::ParseWorker;
use crate::scale::OverlapTracker;
use crate::scale::flow_pool::FlowThreadPool;
use crate::scale::overload::{OverloadState, scale_estimate_count};
use crate::scale::workers::ParseWorkerPool;
use crate::view::{TableDisplay, format_batch_tables};
use crate::window::Aggregator;

use super::PipelineError;
use super::ingest::{drain_flow_timeouts, ingest_packet, new_flow_stage, worker_busy_percent};
use super::ingest_overload::IngestOverload;
use super::replay::ReplayOutcome;
use super::stats::{StatusBar, StatusLine, WatchInput};

/// Stable flow-bucket routing for file replay (live capture uses a per-run random seed).
const REPLAY_HASH_SEED: u64 = 0x9e37_79b9_7f4a_7c15;

pub fn replay_file_scaled(
    path: &str,
    options: &FluxOptions,
    events: &mut Option<EventsSession>,
) -> Result<ReplayOutcome, PipelineError> {
    let replay_started = std::time::Instant::now();
    let filter = options.compile_filter(&NoopResolver)?;
    let enrich_hub = options.build_enrich_hub()?;
    options
        .enrichment_notices(enrich_hub.as_ref())
        .emit_stderr();
    let eval_ctx = options.build_eval_context(&NoopResolver, Some(enrich_hub.clone()));
    let mut source = open_packet_source(Some(path))?;
    let mut agg = Aggregator::new(
        options.window.clone(),
        options.late_grace,
        options.late_policy,
        filter.clone(),
        eval_ctx,
    );

    let hash_seed = REPLAY_HASH_SEED;
    let mut ingest_overload = IngestOverload::new(options, hash_seed);

    let worker_pool = ParseWorkerPool::new(options.workers.max(1), options.queue_policy);
    let mut workers = worker_pool;
    let mut single_worker = ParseWorker::default();
    let mut single_flow = new_flow_stage(options);
    let mut flow_pool = FlowThreadPool::new(options, hash_seed);
    let use_pool = options.uses_split_pipeline(1);

    let mut resize_at: Option<usize> = None;
    if options.workers >= 2 {
        resize_at = Some(6_000);
    }

    let mut overlap = OverlapTracker::default();
    let replay_interval = options.replay_events_interval_secs();
    let mut boundary = replay_interval.map(ReplayBoundaryScheduler::new);
    let replay_tick_secs = replay_interval.map(|s| s as f64).unwrap_or(1.0);
    let mut max_capture_sec = 0u64;
    let mut packet_index = 0usize;
    for pkt in iter_packets_multi(&mut source, "replay") {
        let pkt = pkt?;
        max_capture_sec = max_capture_sec.max(pkt.timestamp_secs);
        if let Ok(l3) = parse_l3(&pkt, options.family, &options.dns_ports) {
            let fp = packet_fingerprint(&pkt, &l3);
            overlap.observe(fp, &pkt.iface);
        }
        packet_index += 1;
        if let Some(idx) = resize_at
            && idx == packet_index
        {
            workers.resize(workers.len().saturating_add(1));
        }

        if use_pool {
            let routed = flow_pool.process_packet(&pkt, options.family, &options.dns_ports);
            for (_thread, ready) in routed {
                if !options.within_time_bounds(ready.timestamp_secs as f64) {
                    continue;
                }
                if ingest_overload.should_skip_ready(&ready) {
                    continue;
                }
                let parsed = flow_pool.stages[0].pair_message(&ready, &options.dns_ports);
                let flow_hash = hash_to_bucket(
                    hash_seed,
                    &FlowKey::from_endpoints(
                        17,
                        &ready.decoded.src_ip[..ready.decoded.src_ip_len as usize],
                        ready.decoded.src_port,
                        &ready.decoded.dst_ip[..ready.decoded.dst_ip_len as usize],
                        ready.decoded.dst_port,
                    ),
                    flow_pool.bucket_map.buckets,
                );
                if !workers.observe_record(&parsed.record, u64::from(flow_hash)) {
                    agg.counters.capture_drops += 1;
                }
                agg.ingest(parsed);
            }
        } else if !ingest_overload.should_skip_single_packet(&pkt) {
            ingest_packet(
                &mut agg,
                &mut single_worker,
                &mut single_flow,
                &pkt,
                options,
            );
        }

        ingest_overload.account_replay(&workers, &agg);
        ingest_overload.apply_after_packet(&mut agg, options);

        if let Some(ref mut sched) = boundary {
            for boundary_ts in sched.on_packet(pkt.timestamp_secs) {
                agg.advance_capture_clock(boundary_ts);
                if let Some(session) = events.as_mut() {
                    write_replay_snapshot(
                        session,
                        options,
                        &agg,
                        path,
                        &filter,
                        &ingest_overload.state,
                        use_pool,
                        &flow_pool,
                        &single_flow,
                        &workers,
                        &single_worker,
                        &overlap,
                        boundary_ts,
                        replay_tick_secs,
                    )?;
                }
            }
        }
    }

    finalize_replay_clock(
        &mut agg,
        options,
        use_pool,
        &mut flow_pool,
        &mut single_worker,
        &mut single_flow,
        &mut workers,
    );

    let snap = agg.snapshot();
    let estimated_total = estimated_messages(&snap, &ingest_overload.state);
    let wall_secs = replay_started.elapsed().as_secs_f64().max(0.001);
    let display = TableDisplay {
        rate_mode: options.rate_mode,
        view_sort: options.view_sort,
        window: options.window.clone(),
        effective_window_secs: ingest_overload
            .state
            .effective_window_secs
            .or(snap.effective_window_secs),
        counted_span_secs: snap.counted_span_secs,
        tick_prev: None,
        tick_interval_secs: if replay_interval.is_some() {
            replay_tick_secs
        } else {
            wall_secs
        },
        replay_wall_secs: Some(wall_secs),
    };
    let suppress_tables = options.events_to_stdout();
    let body = if suppress_tables {
        String::new()
    } else {
        let mut tables = format_batch_tables(
            &snap.counts,
            &options.batch_views,
            options.batch_limit,
            estimated_total,
            options.key_cap,
            options.ede_show_no_ede,
            options.enrich_show_unknown,
            None,
            &display,
        );
        if ingest_overload.state.estimate_marker {
            tables = format!(
                "~ estimates at 1/{}\n{tables}",
                ingest_overload.state.sample_every
            );
        }
        tables
    };

    let status = build_replay_status(
        path,
        options,
        &agg,
        &filter,
        &ingest_overload.state,
        use_pool,
        &flow_pool,
        &single_flow,
        &workers,
        &single_worker,
        &overlap,
        &snap,
        estimated_total,
    );

    if let Some(session) = events.as_mut() {
        let final_ts = max_capture_sec;
        let need_final = boundary.is_none() || session.last_snapshot_capture_ts() != Some(final_ts);
        if need_final {
            write_replay_snapshot(
                session,
                options,
                &agg,
                path,
                &filter,
                &ingest_overload.state,
                use_pool,
                &flow_pool,
                &single_flow,
                &workers,
                &single_worker,
                &overlap,
                final_ts,
                display.tick_interval_secs,
            )?;
        }
        session
            .write_complete(
                CompleteReason::Eof,
                &RunTotals {
                    messages_counted: estimated_total,
                    packets: agg.counters.packets,
                    wall_elapsed_secs: Some(wall_secs),
                },
            )
            .map_err(|e| PipelineError::Config(e.to_string()))?;
    }
    if let Some(hint) = overlap.high_overlap_hint(50.0) {
        eprintln!("{hint}");
    }
    enrich_hub.shutdown();
    Ok(ReplayOutcome {
        body,
        status,
        counts: snap.counts,
    })
}

/// Seal and expire slices after a pcap replay. When pairing is off, keep the rolling window
/// anchored at the last packet timestamp instead of `pair_timeout` past the capture.
#[allow(clippy::too_many_arguments)]
fn finalize_replay_clock(
    agg: &mut Aggregator,
    options: &FluxOptions,
    use_pool: bool,
    flow_pool: &mut FlowThreadPool,
    single_worker: &mut ParseWorker,
    single_flow: &mut FlowStage,
    workers: &mut ParseWorkerPool,
) {
    let max_sec = agg.slices.keys().map(|s| s.0).max().unwrap_or(0);
    agg.tick(max_sec + 1);

    if options.pairing {
        let pair_deadline =
            max_sec.saturating_add(options.pair_timeout.as_secs().saturating_add(1));
        if use_pool {
            let synthetics = flow_pool.drain_pairing_timeouts(pair_deadline);
            for parsed in synthetics {
                let _ = workers.observe_record(&parsed.record, 0);
                agg.ingest(parsed);
            }
        } else {
            drain_flow_timeouts(agg, single_worker, single_flow, pair_deadline);
        }
        agg.catch_up_stall(pair_deadline + 1);
    } else {
        agg.catch_up_stall(max_sec + 1);
    }
}

fn estimated_messages(snap: &crate::window::WindowTotals, overload: &OverloadState) -> u64 {
    if overload.estimate_marker {
        scale_estimate_count(snap.total_messages, overload.sample_every)
    } else {
        snap.total_messages
    }
}

#[allow(clippy::too_many_arguments)]
fn build_replay_status(
    path: &str,
    options: &FluxOptions,
    agg: &Aggregator,
    filter: &crate::filter::CompiledFilter,
    overload: &OverloadState,
    use_pool: bool,
    flow_pool: &FlowThreadPool,
    single_flow: &FlowStage,
    workers: &ParseWorkerPool,
    single_worker: &ParseWorker,
    overlap: &OverlapTracker,
    snap: &crate::window::WindowTotals,
    estimated_total: u64,
) -> StatusBar {
    let parse_busy = if use_pool {
        workers.avg_busy_percent()
    } else {
        worker_busy_percent(single_worker)
    };
    let queue_depth = if use_pool {
        workers.queue_drops
    } else {
        single_worker.stats.queue_depth
    };
    StatusBar {
        input: WatchInput::Replay { path: path.into() },
        window: options.window.clone(),
        effective_window_secs: overload
            .effective_window_secs
            .or(snap.effective_window_secs),
        filter: filter.header.clone(),
        match_stats: snap.match_stats,
        counted_in_window: estimated_total,
        counters: StatusLine {
            packets: agg.counters.packets,
            drops: agg
                .counters
                .capture_drops
                .saturating_add(workers.queue_drops),
            parse_busy_pct: parse_busy,
            queue_depth,
            listener_frames: agg.counters.listener_packets,
            recv_frames_last_tick: None,
        },
        flow: if use_pool {
            flow_pool.merged_counters()
        } else {
            single_flow.counters
        },
        pairing_enabled: options.pairing,
        elapsed_secs: None,
        overload: Some(overload.clone()),
        listener_stats: overlap.format_listener_lines(),
        hints: Vec::new(),
        enrichment_misses: snap.counts.enrichment_misses,
    }
}

#[allow(clippy::too_many_arguments)]
fn write_replay_snapshot(
    session: &mut EventsSession,
    options: &FluxOptions,
    agg: &Aggregator,
    path: &str,
    filter: &crate::filter::CompiledFilter,
    overload: &OverloadState,
    use_pool: bool,
    flow_pool: &FlowThreadPool,
    single_flow: &FlowStage,
    workers: &ParseWorkerPool,
    single_worker: &ParseWorker,
    overlap: &OverlapTracker,
    capture_ts: u64,
    tick_interval_secs: f64,
) -> Result<(), PipelineError> {
    let snap = agg.snapshot();
    let estimated = estimated_messages(&snap, overload);
    let status = build_replay_status(
        path,
        options,
        agg,
        filter,
        overload,
        use_pool,
        flow_pool,
        single_flow,
        workers,
        single_worker,
        overlap,
        &snap,
        estimated,
    );
    session
        .write_replay_snapshot(
            options,
            &snap,
            &status,
            Some(overload),
            estimated,
            tick_interval_secs,
            capture_ts,
            agg.capture_bounds_sec(),
            agg.counters.late_records,
        )
        .map_err(|e| PipelineError::Config(e.to_string()))
}
