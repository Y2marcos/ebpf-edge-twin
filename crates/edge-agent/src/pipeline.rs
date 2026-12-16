//! Event pipeline: shedding -> batching -> WAL, independent of where events
//! come from (kernel ring buffer or simulator).

use crate::clock;
use crate::config::BatchConfig;
use crate::shed::{Mode, Shedder};
use crate::wal::Wal;
use edge_common::{Batch, BatchHeader, TelemetryEvent, EVENT_SIZE};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub struct KernelStats {
    pub reserve_failed: u64,
    pub avail_bytes: u64,
    pub ring_bytes: u64,
    pub submitted: u64,
}

impl KernelStats {
    pub fn fill(&self) -> f64 {
        if self.ring_bytes == 0 {
            0.0
        } else {
            self.avail_bytes as f64 / self.ring_bytes as f64
        }
    }
}

pub struct Pipeline {
    gateway_id: u64,
    epoch: u32,
    cfg: BatchConfig,
    pub shedder: Shedder,
    wal: Arc<Mutex<Wal>>,
    notify: Arc<Notify>,
    batch: Vec<TelemetryEvent>,
    batch_started: Option<Instant>,
    max_ts: u64,
    markers: u64,
    kernel: KernelStats,
    reported: (u64, u64, u64),
    last_marker: Option<Instant>,
    pub events_in: u64,
    pub batches_out: u64,
    /// When the last event arrived from the kernel (or simulator).
    pub last_event_at: Option<Instant>,
}

impl Pipeline {
    pub fn new(gateway_id: u64, epoch: u32, mut cfg: BatchConfig, shedder: Shedder, wal: Arc<Mutex<Wal>>, notify: Arc<Notify>) -> Self {
        // One batch (+ the stats marker) must fit in one WAL segment (and,
        // for MQTT-SN, in one datagram: the caller lowers max_events).
        let fit = (wal.lock().unwrap().max_payload() - edge_common::wire::BATCH_HEADER_LEN - 4) / EVENT_SIZE - 1;
        if cfg.max_events > fit {
            tracing::warn!(requested = cfg.max_events, max = fit, "batch.max_events clamped to WAL segment size");
            cfg.max_events = fit;
        }
        Self {
            gateway_id,
            epoch,
            cfg,
            shedder,
            wal,
            notify,
            batch: Vec::new(),
            batch_started: None,
            max_ts: 0,
            markers: 0,
            kernel: KernelStats::default(),
            reported: (0, 0, 0),
            last_marker: None,
            events_in: 0,
            batches_out: 0,
            last_event_at: None,
        }
    }

    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Start a new epoch (after switching probes: sequence ids restart).
    /// Everything of the old epoch is sealed first.
    pub fn new_epoch(&mut self) -> std::io::Result<u32> {
        self.flush()?;
        let e = self.wal.lock().unwrap().next_epoch()?;
        self.epoch = e;
        self.max_ts = 0;
        self.reported = (0, 0, 0);
        self.kernel = KernelStats::default();
        Ok(e)
    }

    pub fn set_kernel_stats(&mut self, k: KernelStats) {
        self.kernel = k;
        self.shedder.set_fill(k.fill());
    }

    pub fn mode(&self) -> Mode {
        self.shedder.mode()
    }

    pub fn push(&mut self, ev: TelemetryEvent) -> std::io::Result<()> {
        self.events_in += 1;
        self.last_event_at = Some(Instant::now());
        if !self.shedder.admit(&ev) {
            return Ok(());
        }
        self.max_ts = self.max_ts.max(ev.timestamp_ns);
        self.batch.push(ev);
        self.batch_started.get_or_insert_with(Instant::now);
        if self.batch.len() >= self.cfg.max_events {
            self.flush()?;
        }
        Ok(())
    }

    /// Call periodically: flushes a batch that has waited `max_latency_ms`.
    pub fn tick(&mut self) -> std::io::Result<()> {
        let due = self.batch_started.is_some_and(|t| t.elapsed() >= Duration::from_millis(self.cfg.max_latency_ms));
        let counters_moved = self.counters() != self.reported;
        if due || (self.batch.is_empty() && counters_moved) {
            self.flush()?;
        }
        self.wal.lock().unwrap().maybe_flush()
    }

    fn counters(&self) -> (u64, u64, u64) {
        let dropped = self.wal.lock().unwrap().dropped_events;
        (self.kernel.reserve_failed, self.shedder.shed, dropped)
    }

    /// Seal the current batch with an agent-stats marker and append it to the WAL.
    pub fn flush(&mut self) -> std::io::Result<()> {
        let counters = self.counters();
        if self.batch.is_empty() && counters == self.reported {
            return Ok(());
        }
        let (lost, shed, dropped) = counters;
        let marker_due = match self.cfg.marker_every_ms.unwrap_or(0) {
            0 => true,
            ms => counters != self.reported || self.last_marker.is_none_or(|t| t.elapsed() >= Duration::from_millis(ms)),
        };
        if marker_due {
            let ts = if self.max_ts == 0 { clock::monotonic_ns() } else { self.max_ts };
            self.batch.push(TelemetryEvent::agent_stats(ts, self.markers, lost, shed, dropped));
            self.markers += 1;
            self.last_marker = Some(Instant::now());
        }
        let events = std::mem::take(&mut self.batch);
        let header = BatchHeader {
            gateway_id: self.gateway_id,
            epoch: self.epoch,
            batch_id: 0,
            mono_to_wall_ns: clock::mono_to_wall_offset_ns(),
            sent_wall_ns: 0,
            kernel_lost: lost,
            shed: shed + dropped,
            prev_batch_id: 0, // stamped by the uplink at send time
        };
        let n = events.len() as u32;
        let mut batch = Batch { header, events };
        self.wal.lock().unwrap().append(n, |id| {
            batch.header.batch_id = id;
            batch.encode()
        })?;
        self.reported = counters;
        self.batch_started = None;
        self.batches_out += 1;
        self.notify.notify_one();
        Ok(())
    }
}
