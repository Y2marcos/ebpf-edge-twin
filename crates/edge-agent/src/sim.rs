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
    let mut tick = tokio::time::interval(Duration::from_millis(5));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        let now = clock::monotonic_ns();
        while let Some(ev) = pending.filter(|e| e.timestamp_ns <= now) {
            pipeline.push(ev)?;
            pending = synth.next();
        }
        pipeline.set_kernel_stats(KernelStats { ring_bytes: 1 << 20, ..Default::default() });
        pipeline.tick()?;
    }
}
