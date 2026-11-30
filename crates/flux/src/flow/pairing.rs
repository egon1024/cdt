use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use crate::parse::{ObservationRecord, ParsedObservation, QnameHash};

use super::config::FlowConfig;
use super::counters::FlowCounters;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct PairKey {
    client: [u8; 16],
    client_len: u8,
    server: [u8; 16],
    server_len: u8,
    id: u16,
    question: QnameHash,
}

#[derive(Debug, Clone)]
struct OutstandingQuery {
    record: ObservationRecord,
    query_time_ns: u128,
    inserted_sec: u64,
    seq: u64,
}

pub struct PairingState {
    enabled: bool,
    timeout: Duration,
    max_outstanding: usize,
    outstanding: HashMap<PairKey, OutstandingQuery>,
    /// Insertion order for O(1) oldest-first eviction. Entries whose `seq` no longer matches
    /// `outstanding` (paired, timed out, or replaced) are skipped and compacted away.
    order: VecDeque<(u64, PairKey)>,
    next_seq: u64,
    trunc_hints: HashMap<(QnameHash, [u8; 16]), u64>,
    counters: FlowCounters,
}

impl PairingState {
    pub fn new(config: &FlowConfig) -> Self {
        Self {
            enabled: config.pairing,
            timeout: config.pair_timeout,
            max_outstanding: config.pair_max,
            outstanding: HashMap::new(),
            order: VecDeque::new(),
            next_seq: 0,
            trunc_hints: HashMap::new(),
            counters: FlowCounters::default(),
        }
    }

    pub fn counters(&self) -> &FlowCounters {
        &self.counters
    }

    pub fn counters_mut(&mut self) -> &mut FlowCounters {
        &mut self.counters
    }

    pub fn on_message(&mut self, rec: &mut ObservationRecord, timestamp_ns: u128, now_sec: u64) {
        if !self.enabled {
            rec.paired = false;
            rec.latency_ms = 0;
            return;
        }
        if rec.tc_retry {
            return;
        }
        if !rec.qr {
            if rec.transport == crate::parse::TransportProto::Tcp
                && self.tc_retry_pending(rec, now_sec)
            {
                rec.tc_retry = true;
            }
            self.register_query(rec, timestamp_ns, now_sec);
        } else {
            self.pair_response(rec, timestamp_ns, now_sec);
        }
    }

    fn register_query(&mut self, rec: &ObservationRecord, ts_ns: u128, now_sec: u64) {
        let key = pair_key_from_query(rec);
        if !self.outstanding.contains_key(&key) && self.outstanding.len() >= self.max_outstanding {
            self.evict_oldest();
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.outstanding.insert(
            key,
            OutstandingQuery {
                record: rec.clone(),
                query_time_ns: ts_ns,
                inserted_sec: now_sec,
                seq,
            },
        );
        self.order.push_back((seq, key));
        if self.order.len() > self.outstanding.len().saturating_mul(2) + 64 {
            let outstanding = &self.outstanding;
            self.order
                .retain(|(s, k)| outstanding.get(k).is_some_and(|q| q.seq == *s));
        }
    }

    fn pair_response(&mut self, rec: &mut ObservationRecord, ts_ns: u128, now_sec: u64) {
        let key = pair_key_from_response(rec);
        if let Some(q) = self.outstanding.remove(&key) {
            let delta_ms = ts_ns.saturating_sub(q.query_time_ns) / 1_000_000;
            rec.latency_ms = delta_ms.min(u32::MAX as u128) as u32;
            rec.paired = true;
        } else {
            rec.paired = false;
        }
        if rec.flags.tc && rec.transport == crate::parse::TransportProto::Udp {
            let client = initiator_bytes(rec);
            self.trunc_hints.insert(
                (rec.qname_hash, client),
                now_sec.saturating_add(self.timeout.as_secs()),
            );
        }
    }

    fn tc_retry_pending(&self, rec: &ObservationRecord, now_sec: u64) -> bool {
        let client = initiator_bytes(rec);
        self.trunc_hints
            .get(&(rec.qname_hash, client))
            .is_some_and(|expires| *expires >= now_sec)
    }

    fn evict_oldest(&mut self) {
        while let Some((seq, key)) = self.order.pop_front() {
            if self.outstanding.get(&key).is_some_and(|q| q.seq == seq) {
                self.outstanding.remove(&key);
                self.counters.pairing_evicted += 1;
                return;
            }
        }
    }

    pub fn poll_timeouts(&mut self, now_sec: u64) -> Vec<ParsedObservation> {
        if !self.enabled {
            return Vec::new();
        }
        let timeout = self.timeout.as_secs();
        let expired: Vec<PairKey> = self
            .outstanding
            .iter()
            .filter(|(_, q)| now_sec.saturating_sub(q.inserted_sec) >= timeout)
            .map(|(k, _)| *k)
            .collect();
        let mut synthetics = Vec::new();
        for k in expired {
            let Some(q) = self.outstanding.remove(&k) else {
                continue;
            };
            let mut rec = q.record.clone();
            rec.slice_sec = now_sec;
            rec.unanswered = true;
            rec.qr = false;
            rec.paired = false;
            rec.latency_ms = 0;
            synthetics.push(ParsedObservation {
                record: rec,
                ede_blob: Vec::new(),
            });
        }
        self.trunc_hints.retain(|_, expires| *expires >= now_sec);
        synthetics
    }
}

fn pair_key_from_query(rec: &ObservationRecord) -> PairKey {
    PairKey {
        client: rec.src_ip,
        client_len: rec.src_len,
        server: rec.dst_ip,
        server_len: rec.dst_len,
        id: rec.id,
        question: rec.qname_hash,
    }
}

fn pair_key_from_response(rec: &ObservationRecord) -> PairKey {
    PairKey {
        client: rec.dst_ip,
        client_len: rec.dst_len,
        server: rec.src_ip,
        server_len: rec.src_len,
        id: rec.id,
        question: rec.qname_hash,
    }
}

fn initiator_bytes(rec: &ObservationRecord) -> [u8; 16] {
    if rec.initiator_is_src {
        rec.src_ip
    } else {
        rec.dst_ip
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::options::AddressFamily;
    use crate::parse::{DnsFlags, EdnsSummary, TransportProto};

    fn query(id: u16, sec: u64) -> ObservationRecord {
        ObservationRecord {
            slice_sec: sec,
            iface: "t".into(),
            vlan: None,
            family: AddressFamily::V4,
            transport: TransportProto::Udp,
            src_ip: [192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            src_len: 4,
            dst_ip: [192, 0, 2, 53, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            dst_len: 4,
            src_port: 40_000,
            dst_port: 53,
            wire_len: 64,
            malformed: false,
            id,
            qr: false,
            opcode: 0,
            rcode: 0,
            flags: DnsFlags::default(),
            qdcount: 1,
            ancount: 0,
            nscount: 0,
            arcount: 0,
            qname: "test.example.".into(),
            qname_hash: QnameHash(123),
            qtype: 1,
            qclass: 1,
            edns: EdnsSummary::default(),
            ede_off: 0,
            ede_len: 0,
            latency_ms: 0,
            fragment_count: 1,
            segment_count: 1,
            ip_fragmented: false,
            unanswered: false,
            tc_retry: false,
            paired: false,
            initiator_is_src: true,
        }
    }

    #[test]
    fn latency_on_paired_response() {
        let cfg = FlowConfig {
            pairing: true,
            pair_timeout: Duration::from_secs(5),
            pair_max: 100,
            ..FlowConfig::default()
        };
        let mut p = PairingState::new(&cfg);
        let mut q = query(0x10, 10);
        p.on_message(&mut q, 1_000_000_000, 10);
        let mut r = query(0x10, 10);
        r.qr = true;
        r.src_ip = q.dst_ip;
        r.dst_ip = q.src_ip;
        p.on_message(&mut r, 1_050_000_000, 10);
        assert!(r.paired);
        assert_eq!(r.latency_ms, 50);
    }

    #[test]
    fn synthetic_unanswered_in_timeout_slice() {
        let cfg = FlowConfig {
            pairing: true,
            pair_timeout: Duration::from_secs(2),
            pair_max: 100,
            ..FlowConfig::default()
        };
        let mut p = PairingState::new(&cfg);
        let mut q = query(0x20, 5);
        p.on_message(&mut q, 0, 5);
        let synth = p.poll_timeouts(7);
        assert_eq!(synth.len(), 1);
        assert!(synth[0].record.unanswered);
        assert_eq!(synth[0].record.slice_sec, 7);
    }

    fn capped(pair_max: usize) -> PairingState {
        PairingState::new(&FlowConfig {
            pairing: true,
            pair_timeout: Duration::from_secs(5),
            pair_max,
            ..FlowConfig::default()
        })
    }

    #[test]
    fn eviction_removes_oldest_outstanding_first() {
        let mut p = capped(2);
        for id in [1u16, 2] {
            let mut q = query(id, 10);
            p.on_message(&mut q, 0, 10);
        }
        // Answer query 1 so the oldest *outstanding* query is 2.
        let mut r = query(1, 10);
        r.qr = true;
        std::mem::swap(&mut r.src_ip, &mut r.dst_ip);
        p.on_message(&mut r, 1_000_000, 10);
        assert!(r.paired);
        for id in [3u16, 4] {
            let mut q = query(id, 11);
            p.on_message(&mut q, 0, 11);
        }
        assert_eq!(p.counters().pairing_evicted, 1);
        let mut remaining: Vec<u16> = p.outstanding.keys().map(|k| k.id).collect();
        remaining.sort_unstable();
        assert_eq!(remaining, vec![3, 4]);
    }

    #[test]
    fn repeated_query_key_does_not_evict_others() {
        let mut p = capped(2);
        for id in [1u16, 2, 2, 2] {
            let mut q = query(id, 10);
            p.on_message(&mut q, 0, 10);
        }
        assert_eq!(p.counters().pairing_evicted, 0);
        assert_eq!(p.outstanding.len(), 2);
    }

    #[test]
    fn eviction_order_stays_bounded() {
        let mut p = capped(100);
        for i in 0..10_000u32 {
            let mut q = query(i as u16, 10);
            q.qname_hash = QnameHash(u64::from(i));
            p.on_message(&mut q, 0, 10);
        }
        assert_eq!(p.outstanding.len(), 100);
        assert!(p.order.len() <= 2 * 100 + 64 + 1);
    }

    /// Eviction must not scan the outstanding table, so its cost must not grow with `pair_max`.
    #[test]
    fn eviction_cost_independent_of_cap() {
        fn run(pair_max: usize, extra: u32) -> std::time::Duration {
            let mut p = capped(pair_max);
            let total = pair_max as u32 + extra;
            let start = std::time::Instant::now();
            for i in 0..total {
                let mut q = query(i as u16, 10);
                q.qname_hash = QnameHash(u64::from(i));
                p.on_message(&mut q, 0, 10);
            }
            start.elapsed()
        }
        let evictions = 20_000;
        let small = run(100, evictions).max(std::time::Duration::from_millis(1));
        let large = run(20_000, evictions);
        // Linear scan: 20k evictions × 20k entries ≈ 400M steps vs ≈ 2M with a cap of 100.
        assert!(
            large < small * 20,
            "eviction with a large cap took {large:?} vs {small:?} with a small cap"
        );
    }
}
