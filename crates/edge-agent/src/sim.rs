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

pub async fn run(cfg: SimConfig, pipeline: &mut Pipeline) -> anyhow::Result<()> {
    let start = clock::monotonic_ns();
    let mut synth = Synth::new(SynthConfig {
        seed: cfg.seed,
        can_rate_hz: cfg.can_rate_hz,
        start_ns: start,
        incident: (cfg.incident_span_s > 0).then(|| Incident::spread_over(cfg.incident_span_s * 1_000_000_000)),
        ..Default::default()
    });
    let mut pending = synth.next();
    let ring_bytes: u64 = 1 << 20;
    let (mut submitted, mut reserve_failed) = (0u64, 0u64);
    let mut tick = tokio::time::interval(Duration::from_millis(5));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        let now = clock::monotonic_ns();
        while let Some(ev) = pending.filter(|e| e.timestamp_ns <= now) {
            submitted += 1;
            // A failed reserve never gets a sequence id, so it leaves no gap:
            // count a phantom event as lost and deliver the real one.
            if cfg.ring_fill_pct >= 95 && submitted % 200 == 0 {
                reserve_failed += 1;
            }
            pipeline.push(ev)?;
            pending = synth.next();
        }
        pipeline.set_kernel_stats(KernelStats {
            ring_bytes,
            avail_bytes: ring_bytes * cfg.ring_fill_pct.min(100) / 100,
            reserve_failed,
            submitted,
        });
        pipeline.tick()?;
    }
}
