use std::net::IpAddr;
use std::path::Path;
use std::sync::Mutex;
use std::thread::JoinHandle;
use std::time::Duration;

use crossbeam_channel::{Receiver, Sender, bounded};
use dns_enrichment_cache::{
    AsnSnapshot, GeoSnapshot, MmdbProfile, SqliteEnrichmentCache, default_enrichment_db_path,
    now_unix,
};

#[derive(Debug, Clone)]
pub enum CacheWriteOp {
    Asn {
        ip: IpAddr,
        profile: MmdbProfile,
        snapshot: AsnSnapshot,
    },
    Geo {
        ip: IpAddr,
        profile: MmdbProfile,
        snapshot: GeoSnapshot,
    },
}

#[derive(Clone)]
pub struct CacheWriterHandle {
    tx: std::sync::Arc<Mutex<Option<Sender<CacheWriteOp>>>>,
    join: std::sync::Arc<Mutex<Option<JoinHandle<()>>>>,
}

impl CacheWriterHandle {
    pub fn disabled() -> Self {
        Self {
            tx: std::sync::Arc::new(Mutex::new(None)),
            join: std::sync::Arc::new(Mutex::new(None)),
        }
    }

    pub fn spawn(db_path: Option<&Path>, batch_size: usize) -> std::io::Result<Self> {
        let path = db_path
            .map(|p| p.to_path_buf())
            .unwrap_or_else(default_enrichment_db_path);
        let cache =
            SqliteEnrichmentCache::open(&path).map_err(|e| std::io::Error::other(e.to_string()))?;
        let (tx, rx) = bounded(4096);
        let join = std::thread::Builder::new()
            .name("flux-enrich-cache".into())
            .spawn(move || writer_loop(cache, rx, batch_size))?;
        Ok(Self {
            tx: std::sync::Arc::new(Mutex::new(Some(tx))),
            join: std::sync::Arc::new(Mutex::new(Some(join))),
        })
    }

    pub fn queue(&self, op: CacheWriteOp) {
        if let Ok(guard) = self.tx.lock() {
            if let Some(tx) = guard.as_ref() {
                let _ = tx.try_send(op);
            }
        }
    }

    pub fn shutdown(&self) {
        if let Ok(mut tx) = self.tx.lock() {
            tx.take();
        }
        if let Ok(mut join) = self.join.lock() {
            if let Some(handle) = join.take() {
                let _ = handle.join();
            }
        }
    }
}

fn writer_loop(cache: SqliteEnrichmentCache, rx: Receiver<CacheWriteOp>, batch_size: usize) {
    let mut batch = Vec::with_capacity(batch_size);
    loop {
        match rx.recv_timeout(Duration::from_millis(500)) {
            Ok(op) => batch.push(op),
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => {
                if !batch.is_empty() {
                    flush_batch(&cache, &mut batch);
                }
                continue;
            }
            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => {
                while let Ok(op) = rx.try_recv() {
                    batch.push(op);
                }
                if !batch.is_empty() {
                    flush_batch(&cache, &mut batch);
                }
                break;
            }
        }
        if batch.len() >= batch_size {
            flush_batch(&cache, &mut batch);
        }
    }
}

fn flush_batch(cache: &SqliteEnrichmentCache, batch: &mut Vec<CacheWriteOp>) {
    let now = now_unix();
    for op in batch.drain(..) {
        match op {
            CacheWriteOp::Asn {
                ip,
                profile,
                snapshot,
            } => {
                let _ = cache.put_asn(ip, &profile, &snapshot, now);
            }
            CacheWriteOp::Geo {
                ip,
                profile,
                snapshot,
            } => {
                let _ = cache.put_geo(ip, &profile, &snapshot, now);
            }
        }
    }
}
