//! Simulated kernel: paces the deterministic synthetic generator against the
//! real monotonic clock so the agent, WAL, uplink, store and twin can be run
//! end to end on any machine (no root, no CAN hardware).

use crate::clock;
use crate::pipeline::{KernelStats, Pipeline};
use edge_common::synth::{Incident, Synth, SynthConfig};
use std::time::Duration;

pub struct SimConfig {
    pub can_rate_hz: u64,
    /// Seconds after start at which the scripted incident unfolds (0 = none).
    pub incident_span_s: u64,
    pub seed: u64,
    /// Pretend the kernel ring buffer is this full (percent). Above the
    /// shedding threshold the agent sheds low-priority events; at 95% and up
    /// one event in 200 also fails to reserve (kernel loss).
    pub ring_fill_pct: u64,
}

/// The simulated kernel's state lives here, so `run` can be cancelled (to
/// apply an OTA update) and resumed without restarting the traffic.
pub struct Sim {
    cfg: SimConfig,
    synth: Synth,
    pending: Option<edge_common::TelemetryEvent>,
    submitted: u64,
    reserve_failed: u64,
    tick: tokio::time::Interval,
}

impl Sim {
    pub fn new(cfg: SimConfig) -> Self {
        let start = clock::monotonic_ns();
        let mut synth = Synth::new(SynthConfig {
            seed: cfg.seed,
            can_rate_hz: cfg.can_rate_hz,
            start_ns: start,
            incident: (cfg.incident_span_s > 0).then(|| Incident::spread_over(cfg.incident_span_s * 1_000_000_000)),
            ..Default::default()
        });
        let pending = synth.next();
        let mut tick = tokio::time::interval(Duration::from_millis(5));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        Self { cfg, synth, pending, submitted: 0, reserve_failed: 0, tick }
    }

    /// Feed events as their time comes. Cancel-safe.
    pub async fn run(&mut self, pipeline: &mut Pipeline) -> anyhow::Result<()> {
        let ring_bytes: u64 = 1 << 20;
        loop {
            self.tick.tick().await;
            let now = clock::monotonic_ns();
            while let Some(ev) = self.pending.filter(|e| e.timestamp_ns <= now) {
                self.submitted += 1;
                // A failed reserve never gets a sequence id, so it leaves no gap:
                // count a phantom event as lost and deliver the real one.
                if self.cfg.ring_fill_pct >= 95 && self.submitted.is_multiple_of(200) {
                    self.reserve_failed += 1;
                }
                pipeline.push(ev)?;
                self.pending = self.synth.next();
            }
            pipeline.set_kernel_stats(KernelStats {
                ring_bytes,
                avail_bytes: ring_bytes * self.cfg.ring_fill_pct.min(100) / 100,
                reserve_failed: self.reserve_failed,
                submitted: self.submitted,
            });
            pipeline.tick()?;
        }
    }
}

pub async fn run(cfg: SimConfig, pipeline: &mut Pipeline) -> anyhow::Result<()> {
    Sim::new(cfg).run(pipeline).await
}
