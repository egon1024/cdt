//! Multi-interface live capture: socket plan, fused polling, and optional capture threads.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use crossbeam_channel::{Receiver, Sender, bounded};

use crate::capture::{ListenerSpec, LiveCapture, LiveCaptureError, RawPacket};
use crate::options::FluxOptions;
use crate::scale::priority::{ThreadRole, apply_thread_priority};

const CAPTURE_QUEUE_DEPTH: usize = 512;

/// One socket to open (tested without privileges).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedLiveSocket {
    pub iface: String,
    pub fanout_group: u32,
    pub fanout_slot: u32,
    pub fanout_threads: u32,
}

/// Compute how many sockets to open and with which fanout settings.
pub fn plan_live_sockets(listeners: &[ListenerSpec]) -> Vec<PlannedLiveSocket> {
    let mut out = Vec::new();
    let mut group_for_iface: HashMap<String, u32> = HashMap::new();
    let mut next_group = 1u32;
    for spec in listeners {
        let group = *group_for_iface
            .entry(spec.iface.clone())
            .or_insert_with(|| {
                let g = next_group;
                next_group += 1;
                g
            });
        for slot in 0..spec.capture_threads {
            out.push(PlannedLiveSocket {
                iface: spec.iface.clone(),
                fanout_group: group,
                fanout_slot: slot,
                fanout_threads: spec.capture_threads,
            });
        }
    }
    out
}

#[cfg(target_os = "linux")]
pub fn open_planned_sockets(
    plan: &[PlannedLiveSocket],
    promisc: bool,
) -> Result<Vec<LiveCapture>, LiveCaptureError> {
    plan.iter()
        .map(|p| {
            LiveCapture::open_with(
                &p.iface,
                crate::capture::LiveCaptureOpts {
                    promisc,
                    fanout_group: p.fanout_group,
                    fanout_slot: p.fanout_slot,
                    fanout_threads: p.fanout_threads,
                },
            )
        })
        .collect()
}

#[derive(Debug, Default, Clone)]
pub struct PerListenerLiveStats {
    pub frames: HashMap<String, u64>,
    pub drops: HashMap<String, u64>,
    /// Frames received in the last UI tick (reset by `take_tick_frames`).
    tick_frames: HashMap<String, u64>,
}

impl PerListenerLiveStats {
    pub fn record_frame(&mut self, iface: &str) {
        *self.frames.entry(iface.to_string()).or_insert(0) += 1;
        *self.tick_frames.entry(iface.to_string()).or_insert(0) += 1;
    }

    pub fn record_drop(&mut self, iface: &str) {
        *self.drops.entry(iface.to_string()).or_insert(0) += 1;
    }

    pub fn take_tick_frames(&mut self) -> HashMap<String, u64> {
        std::mem::take(&mut self.tick_frames)
    }

    pub fn frames_on_iface(&self, iface: &str) -> u64 {
        self.frames.get(iface).copied().unwrap_or(0)
    }
}

#[cfg(target_os = "linux")]
struct FusedCaptures {
    caps: Vec<LiveCapture>,
    next: usize,
}

#[cfg(target_os = "linux")]
pub struct LivePacketSource {
    mode: CaptureMode,
    stats: Arc<Mutex<PerListenerLiveStats>>,
    stop: Arc<AtomicBool>,
    workers: Vec<JoinHandle<()>>,
    fanout_group_for_iface: HashMap<String, Option<u32>>,
    socket_count: usize,
}

#[cfg(target_os = "linux")]
impl Drop for LivePacketSource {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for handle in self.workers.drain(..) {
            let _ = handle.join();
        }
    }
}

#[cfg(target_os = "linux")]
enum CaptureMode {
    Fused(FusedCaptures),
    Split(Receiver<RawPacket>),
}

#[cfg(target_os = "linux")]
impl LivePacketSource {
    pub fn open(
        listeners: &[ListenerSpec],
        options: &FluxOptions,
    ) -> Result<Self, LiveCaptureError> {
        let plan = plan_live_sockets(listeners);
        let socket_count = plan.len();
        let mut group_for_iface: HashMap<String, u32> = HashMap::new();
        let mut next_group = 1u32;
        let mut fanout_group_for_iface = HashMap::new();
        for spec in listeners {
            let group = *group_for_iface
                .entry(spec.iface.clone())
                .or_insert_with(|| {
                    let g = next_group;
                    next_group += 1;
                    g
                });
            fanout_group_for_iface.insert(
                spec.iface.clone(),
                if spec.capture_threads > 1 {
                    Some(group)
                } else {
                    None
                },
            );
        }
        let caps = open_planned_sockets(&plan, options.promisc)?;
        let stats = Arc::new(Mutex::new(PerListenerLiveStats::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let split = options.uses_split_capture(listeners);
        if split {
            let (tx, rx) = bounded(CAPTURE_QUEUE_DEPTH);
            let mut workers = Vec::new();
            for cap in caps {
                let tx = tx.clone();
                let stats = Arc::clone(&stats);
                let stop = Arc::clone(&stop);
                cap.set_nonblocking()?;
                workers.push(std::thread::spawn(move || {
                    capture_thread_loop(stop, cap, tx, stats)
                }));
            }
            drop(tx);
            Ok(Self {
                mode: CaptureMode::Split(rx),
                stats,
                stop,
                workers,
                fanout_group_for_iface,
                socket_count,
            })
        } else {
            for cap in &caps {
                cap.set_nonblocking()?;
            }
            Ok(Self {
                mode: CaptureMode::Fused(FusedCaptures { caps, next: 0 }),
                stats,
                stop,
                workers: Vec::new(),
                fanout_group_for_iface,
                socket_count,
            })
        }
    }

    pub fn socket_count(&self) -> usize {
        self.socket_count
    }

    pub fn fanout_group(&self, iface: &str) -> Option<u32> {
        self.fanout_group_for_iface.get(iface).copied().flatten()
    }

    pub fn stats_snapshot(&self) -> PerListenerLiveStats {
        self.stats.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn take_tick_frames(&self) -> HashMap<String, u64> {
        self.stats
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take_tick_frames()
    }

    pub fn try_recv_one(&mut self) -> Option<RawPacket> {
        match &mut self.mode {
            CaptureMode::Split(rx) => rx.try_recv().ok(),
            CaptureMode::Fused(fused) => fused.try_recv_one(&self.stats),
        }
    }

    pub fn drain(&mut self, max_packets: u64, mut on_packet: impl FnMut(RawPacket)) -> u64 {
        let mut n = 0u64;
        while n < max_packets {
            match self.try_recv_one() {
                Some(pkt) => {
                    on_packet(pkt);
                    n += 1;
                }
                None => break,
            }
        }
        n
    }
}

#[cfg(target_os = "linux")]
impl FusedCaptures {
    fn try_recv_one(&mut self, stats: &Arc<Mutex<PerListenerLiveStats>>) -> Option<RawPacket> {
        if self.caps.is_empty() {
            return None;
        }
        let len = self.caps.len();
        for _ in 0..len {
            let idx = self.next % len;
            self.next = self.next.wrapping_add(1);
            match self.caps[idx].try_recv_packet() {
                Ok(Some(pkt)) => {
                    let iface = pkt.iface.to_string();
                    stats
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .record_frame(&iface);
                    return Some(pkt);
                }
                Ok(None) => continue,
                Err(_) => continue,
            }
        }
        None
    }
}

#[cfg(target_os = "linux")]
fn capture_thread_loop(
    stop: Arc<AtomicBool>,
    cap: LiveCapture,
    tx: Sender<RawPacket>,
    stats: Arc<Mutex<PerListenerLiveStats>>,
) {
    apply_thread_priority(ThreadRole::Capture);
    let iface = cap.iface().to_string();
    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        match cap.try_recv_packet() {
            Ok(Some(pkt)) => match tx.try_send(pkt) {
                Ok(()) => {
                    stats
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .record_frame(&iface);
                }
                Err(crossbeam_channel::TrySendError::Disconnected(_)) => break,
                Err(_) => {
                    stats
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .record_drop(&iface);
                }
            },
            Ok(None) => {
                // Non-blocking recv: don't spin (multi-listener mode = one thread per socket).
                if cap.poll_readable(25).unwrap_or(false) {
                    continue;
                }
            }
            Err(_) => std::thread::sleep(std::time::Duration::from_millis(1)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_counts_sockets_and_fanout_slots() {
        let listeners = vec![
            ListenerSpec {
                iface: "eth0".into(),
                capture_threads: 2,
            },
            ListenerSpec {
                iface: "lo".into(),
                capture_threads: 1,
            },
        ];
        let plan = plan_live_sockets(&listeners);
        assert_eq!(plan.len(), 3);
        assert_eq!(plan[0].iface, "eth0");
        assert_eq!(plan[0].fanout_group, 1);
        assert_eq!(plan[0].fanout_slot, 0);
        assert_eq!(plan[1].fanout_slot, 1);
        assert_eq!(plan[1].fanout_threads, 2);
        assert_eq!(plan[2].iface, "lo");
        assert_eq!(plan[2].fanout_group, 2);
        assert_eq!(plan[2].fanout_slot, 0);
    }

    #[test]
    fn per_listener_stats_tick_reset() {
        let mut s = PerListenerLiveStats::default();
        s.record_frame("eth0");
        s.record_frame("eth0");
        s.record_frame("lo");
        assert_eq!(s.frames_on_iface("eth0"), 2);
        let tick = s.take_tick_frames();
        assert_eq!(tick.get("eth0"), Some(&2));
        assert!(s.take_tick_frames().is_empty());
    }
}
