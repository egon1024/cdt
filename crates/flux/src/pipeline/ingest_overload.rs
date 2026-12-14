//! Memory budget and overload policy shared by replay and live ingest.

use crate::flow::{FlowKey, hash_to_bucket};
use crate::options::FluxOptions;
use crate::parse::ParseWorker;
use crate::scale::memory::{MemoryBudget, MemoryCounters};
use crate::scale::overload::{OverloadPolicy, OverloadState};
use crate::scale::workers::ParseWorkerPool;
use crate::window::Aggregator;

pub struct IngestOverload {
    pub state: OverloadState,
    mem: MemoryCounters,
    budget: MemoryBudget,
    hash_seed: u64,
}

impl IngestOverload {
    pub fn new(options: &FluxOptions, hash_seed: u64) -> Self {
        let mut state = OverloadState::new(options.overload_policy);
        state.sample_every = 4;
        Self {
            state,
            mem: MemoryCounters::default(),
            budget: MemoryBudget::from_limit(options.memory_limit_bytes()),
            hash_seed,
        }
    }

    pub fn should_skip_single_packet(&mut self, pkt: &crate::capture::RawPacket) -> bool {
        if self.state.policy == OverloadPolicy::Drop && self.budget.is_over(self.mem.total()) {
            self.state.refuse_record();
            return true;
        }
        if self.state.policy == OverloadPolicy::Sample
            && !self
                .state
                .should_admit_sample(self.hash_seed.wrapping_add(pkt.timestamp_secs))
        {
            return true;
        }
        false
    }

    pub fn should_skip_ready(&mut self, ready: &crate::flow::DnsMessageReady) -> bool {
        if self.state.policy == OverloadPolicy::Drop && self.budget.is_over(self.mem.total()) {
            self.state.refuse_record();
            return true;
        }
        if self.state.policy == OverloadPolicy::Sample {
            let key = FlowKey::from_endpoints(
                17,
                &ready.decoded.src_ip[..ready.decoded.src_ip_len as usize],
                ready.decoded.src_port,
                &ready.decoded.dst_ip[..ready.decoded.dst_ip_len as usize],
                ready.decoded.dst_port,
            );
            let bucket = hash_to_bucket(self.hash_seed, &key, 65536);
            if !self.state.should_admit_sample(u64::from(bucket)) {
                return true;
            }
        }
        false
    }

    pub fn account_live(
        &mut self,
        use_pool: bool,
        workers: &ParseWorkerPool,
        single_worker: &ParseWorker,
        agg: &Aggregator,
    ) {
        self.mem.arena_bytes = 0;
        if use_pool {
            workers.account_memory(&mut self.mem);
        } else {
            self.mem.arena_bytes = single_worker.arena.capacity();
        }
        self.mem.record_bytes = agg
            .record_count()
            .saturating_mul(std::mem::size_of::<crate::parse::ObservationRecord>());
    }

    pub fn account_replay(&mut self, workers: &ParseWorkerPool, agg: &Aggregator) {
        account_replay_memory(&mut self.mem, workers, agg);
    }

    pub fn apply_after_packet(&mut self, agg: &mut Aggregator, options: &FluxOptions) {
        if !self.budget.is_over(self.mem.total()) {
            return;
        }
        if self.state.policy == OverloadPolicy::Compact {
            self.state.mark_active();
            self.state.compact_blocks_refilter = true;
            let record_size = std::mem::size_of::<crate::parse::ObservationRecord>();
            while self.budget.is_over(self.mem.total()) {
                let oldest = agg
                    .slices
                    .iter()
                    .filter(|(_, s)| !s.records.is_empty())
                    .min_by_key(|(id, _)| id.0)
                    .map(|(id, _)| *id);
                let Some(oldest) = oldest else {
                    break;
                };
                self.state.compacted_slices = self.state.compacted_slices.saturating_add(1);
                agg.clear_slice_records(oldest);
                self.mem.record_bytes = agg.record_count().saturating_mul(record_size);
            }
            return;
        }
        if self.state.policy != OverloadPolicy::Shrink {
            return;
        }
        let configured = match options.window {
            crate::options::WindowMode::Seconds(s) => s,
            crate::options::WindowMode::All => return,
        };
        let eff = (configured / 2).max(1);
        self.state.shrink_window(configured, eff);
        agg.catch_up_stall(agg.now_sec);
    }
}

pub fn account_replay_memory(
    mem: &mut MemoryCounters,
    workers: &ParseWorkerPool,
    agg: &Aggregator,
) {
    workers.account_memory(mem);
    mem.record_bytes = agg
        .record_count()
        .saturating_mul(std::mem::size_of::<crate::parse::ObservationRecord>());
}
