use crate::parse::ObservationRecord;

#[derive(Debug, Default, Clone)]
pub struct ParseStats {
    pub records_parsed: u64,
    pub malformed: u64,
    pub busy_ns: u64,
    pub idle_ns: u64,
    pub queue_depth: u64,
}

/// Per-worker parse statistics. Records themselves live only in the aggregator's window
/// slices; the worker must not retain them or live capture grows without bound.
#[derive(Debug, Default)]
pub struct ParseWorker {
    pub arena: Vec<u8>,
    pub stats: ParseStats,
}

impl ParseWorker {
    pub fn observe(&mut self, rec: &ObservationRecord) {
        if rec.malformed {
            self.stats.malformed += 1;
        }
        self.stats.records_parsed += 1;
    }

    pub fn push_record(&mut self, rec: ObservationRecord) {
        self.observe(&rec);
    }

    pub fn recycle_arena(&mut self) {
        self.arena.clear();
        self.arena.shrink_to_fit();
        self.arena.reserve(4096);
    }
}
