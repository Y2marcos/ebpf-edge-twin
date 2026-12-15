//! Time-travel seek benchmark (spec target: < 150 ms to reconstruct any
//! historical timestamp across a 1-million-event trace).
//!
//!     cargo run --release -p edge-twin --example seek_bench -- [events] [seeks]

use edge_common::synth::{Incident, Rng, Synth, SynthConfig};
use edge_common::StoredEvent;
use edge_twin::*;
use std::time::Instant;

fn main() {
    let mut args = std::env::args().skip(1);
    let n: usize = args.next().and_then(|a| a.parse().ok()).unwrap_or(1_000_000);
    let seeks: usize = args.next().and_then(|a| a.parse().ok()).unwrap_or(500);

    let rules: Rules = serde_json::from_str(SAMPLE_RULES).unwrap();
    let twin = Twin::new(Dbc::parse(SAMPLE_DBC).unwrap(), rules);
    let span_s = (n as u64 / 10_000).max(1); // 10k CAN frames/s
    let cfg = SynthConfig { incident: Some(Incident::spread_over(span_s * 1_000_000_000)), ..Default::default() };

    let t0 = Instant::now();
    let mut log = MemLog::new();
    let mut snaps = MemSnapshots::new();
    let mut builder = SnapshotBuilder::new(twin.clone(), SnapshotPolicy::default());
    for ev in Synth::new(cfg).take(n) {
        let e = StoredEvent { epoch: 1, ev };
        log.push(e).unwrap();
        builder.push(&e, &mut snaps).unwrap();
    }
    let ingest = t0.elapsed();
    let n_snaps = snaps.indices().len();
    println!(
        "ingest+snapshot: {n} events in {:.2?} ({:.2} M events/s), {} snapshots, avg {:.1} KiB",
        ingest,
        n as f64 / ingest.as_secs_f64() / 1e6,
        n_snaps,
        snaps.total_bytes() as f64 / n_snaps as f64 / 1024.0
    );

    let first = log.key_at(0).unwrap().unwrap().timestamp_ns;
    let last = log.key_at(log.len() - 1).unwrap().unwrap().timestamp_ns;
    let mut rng = Rng::new(42);
    let mut lat = Vec::with_capacity(seeks);
    let mut max_replayed = 0;
    for _ in 0..seeks {
        let t = first + rng.below(last - first + 1);
        // Cold cursor every time: worst case (snapshot decode + delta replay).
        let mut r = Replayer::new(twin.clone(), &log, &snaps);
        let s = Instant::now();
        let st = r.seek_time(1, t).unwrap();
        lat.push(s.elapsed().as_secs_f64() * 1e3);
        max_replayed = max_replayed.max(st.replayed);
        std::hint::black_box(r.state());
    }
    lat.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let pct = |p: f64| lat[((lat.len() as f64 - 1.0) * p) as usize];
    println!(
        "cold seek over {seeks} random timestamps: p50 {:.2} ms, p99 {:.2} ms, max {:.2} ms (max deltas replayed {max_replayed})",
        pct(0.5),
        pct(0.99),
        lat[lat.len() - 1]
    );

    // Determinism spot check against a full replay from genesis.
    let t = Instant::now();
    let full = replay_from_genesis(&twin, &log, log.len()).unwrap();
    let full_t = t.elapsed();
    let mut r = Replayer::new(twin.clone(), &log, &snaps);
    r.seek_index(log.len()).unwrap();
    assert_eq!(r.state().digest(), full.digest());
    println!(
        "full replay from genesis: {:.2?} ({:.2} M events/s); snapshot path digest == genesis digest: {:016x}",
        full_t,
        n as f64 / full_t.as_secs_f64() / 1e6,
        full.digest()
    );
    let mut by_tag = std::collections::BTreeMap::new();
    for a in &full.derived.alerts {
        *by_tag.entry(a.kind.tag()).or_insert(0u32) += 1;
    }
    if std::env::var("BENCH_DEBUG").is_ok() { for a in full.derived.alerts.iter().take(6) { println!("{a:?}"); } }
    println!("alerts raised: {} (last {} retained: {by_tag:?})", full.derived.alerts_total, full.derived.alerts.len());
}
