//! Seek benchmark against the on-disk store (append-only log + snapshot files),
//! i.e. what the twin UI pays per scrub.
//!
//!     cargo run --release -p edge-store --example seek_bench_file -- [events] [seeks]

use edge_common::synth::{Incident, Rng, Synth, SynthConfig};
use edge_common::{Batch, BatchHeader};
use edge_store::{Partition, PartitionConfig};
use edge_twin::replay::{EventLog, Replayer, SnapshotPolicy, SnapshotStore};
use edge_twin::{Dbc, Rules, Twin};
use std::time::Instant;

fn main() {
    let mut args = std::env::args().skip(1);
    let n: usize = args.next().and_then(|a| a.parse().ok()).unwrap_or(1_000_000);
    let seeks: usize = args.next().and_then(|a| a.parse().ok()).unwrap_or(500);
    let dir = std::env::temp_dir().join(format!("edge-seek-bench-{}", std::process::id()));
    let rules: Rules = serde_json::from_str(edge_twin::SAMPLE_RULES).unwrap();
    let cfg = PartitionConfig {
        twin: Twin::new(Dbc::parse(edge_twin::SAMPLE_DBC).unwrap(), rules),
        policy: SnapshotPolicy::default(),
        reorder_window_ns: 50_000_000,
        durable: false,
        segment_events: edge_store::log::DEFAULT_SEGMENT_EVENTS,
        retention: Default::default(),
    };
    let mut p = Partition::open(&dir, 1, &cfg).unwrap();
    let span = (n as u64 / 10_000).max(1) * 1_000_000_000;
    let events: Vec<_> = Synth::new(SynthConfig { incident: Some(Incident::spread_over(span)), ..Default::default() }).take(n).collect();
    let t0 = Instant::now();
    for (i, chunk) in events.chunks(512).enumerate() {
        let b = Batch {
            header: BatchHeader { gateway_id: 1, epoch: 1, batch_id: i as u64 + 1, ..Default::default() },
            events: chunk.to_vec(),
        };
        p.ingest(&b).unwrap();
    }
    p.flush(true).unwrap();
    let ingest = t0.elapsed();
    println!(
        "ingest: {} events in {:.2?} ({:.2} M events/s), {} snapshots on disk",
        p.log.len(),
        ingest,
        n as f64 / ingest.as_secs_f64() / 1e6,
        p.snaps.indices().len()
    );

    let first = p.log.key_at(0).unwrap().unwrap().timestamp_ns;
    let last = p.log.last_key().unwrap().timestamp_ns;
    let bench = |p: &Partition, label: &str| {
        let mut rng = Rng::new(9);
        let mut lat = Vec::new();
        for _ in 0..seeks {
            let t = first + rng.below(last - first + 1);
            let mut r = Replayer::new(cfg.twin.clone(), &p.log, &p.snaps);
            let s = Instant::now();
            r.seek_time(1, t).unwrap();
            lat.push(s.elapsed().as_secs_f64() * 1e3);
        }
        lat.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let pct = |q: f64| lat[((lat.len() - 1) as f64 * q) as usize];
        println!(
            "cold seek from disk ({label}, {:.1} bytes/event) over {seeks} random timestamps: p50 {:.2} ms, p99 {:.2} ms, max {:.2} ms",
            p.disk_usage(None).bytes_per_event,
            pct(0.5),
            pct(0.99),
            lat[lat.len() - 1]
        );
    };
    bench(&p, "plain segments");

    // Pack every sealed segment, as the store does in the background.
    let t0 = Instant::now();
    for j in p.pack_jobs() {
        edge_store::log::pack_segment(&j).unwrap();
        p.install_packed(&j).unwrap();
    }
    let u = p.disk_usage(None);
    println!("packed {} of {} segments in {:.2?}", u.packed_segments, u.segments, t0.elapsed());
    bench(&p, "packed segments");
    std::fs::remove_dir_all(&dir).ok();
}
