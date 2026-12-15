//! End to end without a kernel: synthetic events -> shedder -> WAL while the
//! store is unreachable, then the store comes up, the uplink drains the WAL,
//! the uplink is cut mid-stream and resumes, and the store ends up with every
//! event exactly once, strictly ordered, and a twin that saw the incident.

use edge_agent::config::BatchConfig;
use edge_agent::pipeline::Pipeline;
use edge_agent::shed::{ShedConfig, Shedder};
use edge_agent::uplink::{self, UplinkStats};
use edge_agent::wal::{Wal, WalConfig};
use edge_common::synth::{Incident, Synth, SynthConfig};
use edge_store::{router, PartitionConfig, Store};
use edge_twin::replay::{EventLog, SnapshotPolicy};
use edge_twin::{Dbc, Rules, Twin};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;

const N: usize = 30_000;

fn store_cfg() -> PartitionConfig {
    let rules: Rules = serde_json::from_str(edge_twin::SAMPLE_RULES).unwrap();
    PartitionConfig {
        twin: Twin::new(Dbc::parse(edge_twin::SAMPLE_DBC).unwrap(), rules),
        policy: SnapshotPolicy { every_events: 5_000, every_ns: u64::MAX },
        reorder_window_ns: 50_000_000,
        durable: false,
    }
}

async fn wait_until(mut f: impl FnMut() -> bool) {
    for _ in 0..400 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn survives_partition_and_delivers_exactly_once() {
    let dir = tempfile::tempdir().unwrap();
    let wal = Wal::open(WalConfig {
        dir: dir.path().join("wal"),
        fsync: false,
        ..Default::default()
    })
    .unwrap();
    let epoch = wal.next_epoch().unwrap();
    let wal = Arc::new(Mutex::new(wal));
    let notify = Arc::new(Notify::new());
    let mut p = Pipeline::new(
        0xABCD,
        epoch,
        BatchConfig { max_events: 400, max_latency_ms: 0 },
        Shedder::new(ShedConfig::default()),
        wal.clone(),
        notify.clone(),
    );

    // 1. Store unreachable: everything lands in the WAL.
    let incident = Incident { overheat_at_ns: 0, ..Incident::spread_over(N as u64 * 100_000) };
    let synth = Synth::new(SynthConfig { incident: Some(incident), ..Default::default() });
    for ev in synth.take(N) {
        p.push(ev).unwrap();
    }
    p.flush().unwrap();
    let batches = wal.lock().unwrap().pending().len();
    assert!(batches >= N / 400);

    // 2. Store comes up; uplink drains.
    let store = Arc::new(Store::open(dir.path().join("store"), store_cfg()).unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/ingest", listener.local_addr().unwrap());
    let app = router(store.clone());
    tokio::spawn(async move { axum::serve(listener, app).await });
    let stats = Arc::new(UplinkStats::default());
    let up = tokio::spawn(uplink::run(url.clone(), wal.clone(), notify.clone(), stats.clone()));
    wait_until(|| wal.lock().unwrap().pending().len() < batches / 2).await;

    // 3. Cut the link mid-stream (in-flight batches lose their acks), resume.
    up.abort();
    let _ = up.await;
    tokio::spawn(uplink::run(url, wal.clone(), notify.clone(), stats.clone()));
    wait_until(|| wal.lock().unwrap().pending().is_empty()).await;
    store.flush_idle(Duration::ZERO);

    // 4. Check the store via its public API.
    let gws = store_snapshot(&store);
    assert_eq!(gws["events"].as_u64().unwrap(), (N + batches) as u64, "every event plus one marker per batch, once");
    assert_eq!(gws["seq_missing"].as_u64().unwrap(), 0);
    let alerts: Vec<String> = gws["alerts"].as_array().unwrap().iter().map(|a| a.as_str().unwrap().to_string()).collect();
    for want in ["can_timeout", "signal_out_of_range", "drop_burst", "syscall", "connect_denied"] {
        assert!(alerts.iter().any(|a| a == want), "missing {want} in {alerts:?}");
    }
    assert!(!alerts.iter().any(|a| a == "sequence_gap"), "{alerts:?}");
}

/// Inspect the store's partition directly (same process).
fn store_snapshot(store: &Store) -> serde_json::Value {
    store.inspect(0xABCD, |p| {
        let head = p.head();
        let mut prev = None;
        p.log
            .visit(0..p.log.len(), &mut |e| {
                assert!(prev.is_none_or(|k| k < e.key()), "log not strictly ordered");
                prev = Some(e.key());
            })
            .unwrap();
        serde_json::json!({
            "events": p.log.len(),
            "seq_missing": head.seq.missing(),
            "alerts": head.derived.alerts.iter().map(|a| a.kind.tag()).collect::<Vec<_>>(),
        })
    })
    .expect("partition exists")
}
