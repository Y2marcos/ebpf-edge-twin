//! End to end without a kernel: synthetic events -> shedder -> WAL -> uplink
//! -> store, over each transport.
//!
//! * WebSocket: the store is down while the WAL fills, comes up, and the link
//!   is cut mid-stream and resumed.
//! * WSS with signed batches: TLS with a private CA, and a gateway with the
//!   wrong token is refused.
//! * MQTT-SN over a UDP link that loses and reorders datagrams.
//!
//! Every test ends with every event in the store exactly once, strictly
//! ordered, and a twin that saw the scripted incident.

use edge_agent::config::{BatchConfig, UplinkSettings};
use edge_agent::pipeline::Pipeline;
use edge_agent::shed::{ShedConfig, Shedder};
use edge_agent::uplink::{self, Uplink, UplinkStats};
use edge_agent::wal::{Wal, WalConfig};
use edge_common::synth::{Incident, Synth, SynthConfig};
use edge_store::{router, PartitionConfig, Store};
use edge_twin::replay::{EventLog, SnapshotPolicy};
use edge_twin::{Dbc, Rules, Twin};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::Notify;

const N: usize = 30_000;
const GW: u64 = 0xABCD;

fn store_cfg() -> PartitionConfig {
    let rules: Rules = serde_json::from_str(edge_twin::SAMPLE_RULES).unwrap();
    PartitionConfig {
        twin: Twin::new(Dbc::parse(edge_twin::SAMPLE_DBC).unwrap(), rules),
        policy: SnapshotPolicy { every_events: 5_000, every_ns: u64::MAX },
        reorder_window_ns: 50_000_000,
        durable: false,
        segment_events: edge_store::log::DEFAULT_SEGMENT_EVENTS,
        retention: Default::default(),
    }
}

async fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..1200 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for {what}");
}

struct Gateway {
    wal: Arc<Mutex<Wal>>,
    notify: Arc<Notify>,
    batches: usize,
    markers: u64,
}

/// Run N synthetic events through the pipeline into a fresh WAL.
fn fill_wal(dir: &std::path::Path, batch: BatchConfig) -> Gateway {
    let wal = Wal::open(WalConfig { dir: dir.join("wal"), fsync: false, ..Default::default() }).unwrap();
    let epoch = wal.next_epoch().unwrap();
    let wal = Arc::new(Mutex::new(wal));
    let notify = Arc::new(Notify::new());
    let mut p = Pipeline::new(GW, epoch, batch, Shedder::new(ShedConfig::default()), wal.clone(), notify.clone());
    let incident = Incident { overheat_at_ns: 0, ..Incident::spread_over(N as u64 * 100_000) };
    for ev in Synth::new(SynthConfig { incident: Some(incident), ..Default::default() }).take(N) {
        p.push(ev).unwrap();
    }
    p.flush().unwrap();
    let batches = wal.lock().unwrap().pending().len();
    let markers = wal_events(&wal) - N as u64;
    Gateway { wal, notify, batches, markers }
}

fn wal_events(wal: &Mutex<Wal>) -> u64 {
    let w = wal.lock().unwrap();
    w.pending().iter().map(|e| edge_common::Batch::decode(&w.read(e).unwrap()).unwrap().events.len() as u64).sum()
}

fn uplink(url: &str, g: &Gateway, settings: UplinkSettings, token: Option<&str>, stats: &Arc<UplinkStats>) -> Uplink {
    Uplink {
        url: url.to_string(),
        gateway_id: GW,
        settings,
        token: token.map(|t| t.as_bytes().to_vec()),
        wal: g.wal.clone(),
        notify: g.notify.clone(),
        stats: stats.clone(),
    }
}

/// Check the store's partition directly (same process).
fn assert_complete(store: &Store, g: &Gateway) {
    store.flush_idle(Duration::ZERO);
    store
        .inspect(GW, |p| {
            let head = p.head();
            let mut prev = None;
            p.log
                .visit(0..p.log.len(), &mut |e| {
                    assert!(prev.is_none_or(|k| k < e.key()), "log not strictly ordered");
                    prev = Some(e.key());
                })
                .unwrap();
            assert_eq!(p.log.len(), N as u64 + g.markers, "every event plus the stats markers, once");
            assert_eq!(head.seq.missing(), 0);
            let alerts: Vec<_> = head.derived.alerts.iter().map(|a| a.kind.tag()).collect();
            for want in ["can_timeout", "signal_out_of_range", "drop_burst", "syscall", "connect_denied"] {
                assert!(alerts.contains(&want), "missing {want} in {alerts:?}");
            }
            assert!(!alerts.contains(&"sequence_gap"), "{alerts:?}");
        })
        .expect("partition exists");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn survives_partition_and_delivers_exactly_once() {
    let dir = tempfile::tempdir().unwrap();
    let g = fill_wal(dir.path(), BatchConfig { max_events: 400, max_latency_ms: 0, marker_every_ms: None });
    assert!(g.batches >= N / 400);
    assert_eq!(g.markers, g.batches as u64, "one stats marker per batch by default");

    // Store comes up after the WAL filled; uplink drains.
    let store = Arc::new(Store::open(dir.path().join("store"), store_cfg()).unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/ingest", listener.local_addr().unwrap());
    let app = router(store.clone());
    tokio::spawn(async move { axum::serve(listener, app).await });
    let stats = Arc::new(UplinkStats::default());
    let up = tokio::spawn(uplink::run(uplink(&url, &g, UplinkSettings::default(), None, &stats)));
    wait_until("half the WAL", || g.wal.lock().unwrap().pending().len() < g.batches / 2).await;

    // Cut the link mid-stream (in-flight batches lose their acks), resume.
    up.abort();
    let _ = up.await;
    tokio::spawn(uplink::run(uplink(&url, &g, UplinkSettings::default(), None, &stats)));
    wait_until("an empty WAL", || g.wal.lock().unwrap().pending().is_empty()).await;
    assert_complete(&store, &g);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_with_signed_batches() {
    let dir = tempfile::tempdir().unwrap();
    let g = fill_wal(dir.path(), BatchConfig { max_events: 400, max_latency_ms: 0, marker_every_ms: None });

    // A private CA: a self-signed certificate for "localhost".
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let (cert, key, ca) = (dir.path().join("cert.pem"), dir.path().join("key.pem"), dir.path().join("ca.pem"));
    std::fs::write(&cert, ck.cert.pem()).unwrap();
    std::fs::write(&key, ck.signing_key.serialize_pem()).unwrap();
    std::fs::write(&ca, ck.cert.pem()).unwrap();

    let tokens: BTreeMap<u64, Vec<u8>> = edge_store::parse_tokens(&format!("{GW:016x} correct-horse-battery-staple\n")).unwrap();
    let store = Arc::new(Store::open(dir.path().join("store"), store_cfg()).unwrap().with_tokens(tokens));
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    let tls = edge_store::tls::TlsListener::new(tcp, edge_store::tls::server_config(&cert, &key).unwrap()).unwrap();
    let app = router(store.clone());
    tokio::spawn(async move { axum::serve(tls, app).await });
    let url = format!("wss://localhost:{port}/ingest");
    let settings = UplinkSettings { ca_file: Some(ca), ..Default::default() };

    // Wrong token: every batch is refused and nothing is acknowledged.
    let stats = Arc::new(UplinkStats::default());
    let bad = tokio::spawn(uplink::run(uplink(&url, &g, settings.clone(), Some("not-the-right-token"), &stats)));
    tokio::time::sleep(Duration::from_millis(800)).await;
    bad.abort();
    assert!(stats.reconnects.load(Ordering::Relaxed) >= 1, "store must close the session");
    assert_eq!(stats.acked.load(Ordering::Relaxed), 0);
    assert_eq!(g.wal.lock().unwrap().pending().len(), g.batches);
    assert!(store.inspect(GW, |p| p.log.len()).is_none_or(|n| n == 0));

    // Right token over TLS: everything arrives.
    let stats = Arc::new(UplinkStats::default());
    tokio::spawn(uplink::run(uplink(&url, &g, settings, Some("correct-horse-battery-staple"), &stats)));
    wait_until("an empty WAL", || g.wal.lock().unwrap().pending().is_empty()).await;
    assert_complete(&store, &g);
}

/// UDP relay that drops `loss` of the datagrams in each direction and holds
/// back every 7th one until the next arrives (reordering).
async fn lossy_relay(upstream: SocketAddr, loss: f64) -> SocketAddr {
    let front = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let back = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    back.connect(upstream).await.unwrap();
    let addr = front.local_addr().unwrap();
    let (front, back) = (Arc::new(front), Arc::new(back));
    let client: Arc<Mutex<Option<SocketAddr>>> = Arc::default();
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut rnd = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed >> 11) as f64 / (1u64 << 53) as f64
    };
    let drop_up: Vec<bool> = (0..1_000_000).map(|_| rnd() < loss).collect();
    let drop_down: Vec<bool> = (0..1_000_000).map(|_| rnd() < loss).collect();
    {
        let (front, back, client) = (front.clone(), back.clone(), client.clone());
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_536];
            let mut held: Option<Vec<u8>> = None;
            for i in (0..usize::MAX).cycle() {
                let (n, from) = front.recv_from(&mut buf).await.unwrap();
                *client.lock().unwrap() = Some(from);
                if drop_up[i % drop_up.len()] {
                    continue;
                }
                if i % 7 == 3 && held.is_none() {
                    held = Some(buf[..n].to_vec());
                    continue;
                }
                let _ = back.send(&buf[..n]).await;
                if let Some(h) = held.take() {
                    let _ = back.send(&h).await;
                }
            }
        });
    }
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_536];
        for i in (0..usize::MAX).cycle() {
            let n = back.recv(&mut buf).await.unwrap();
            if drop_down[i % drop_down.len()] {
                continue;
            }
            let to = *client.lock().unwrap();
            if let Some(to) = to {
                let _ = front.send_to(&buf[..n], to).await;
            }
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mqttsn_over_a_lossy_link() {
    let dir = tempfile::tempdir().unwrap();
    // Batches sized for 1,400-byte datagrams, stats markers every 250 ms.
    let g = fill_wal(dir.path(), BatchConfig { max_events: 12, max_latency_ms: 0, marker_every_ms: Some(250) });
    assert!(g.markers < g.batches as u64 / 4, "markers are not in every small batch");

    let tokens = edge_store::parse_tokens(&format!("{GW:016x} correct-horse-battery-staple\n")).unwrap();
    let store = Arc::new(Store::open(dir.path().join("store"), store_cfg()).unwrap().with_tokens(tokens));
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let store_addr = sock.local_addr().unwrap();
    tokio::spawn(edge_store::mqttsn::serve(sock, store.clone()));
    let relay = lossy_relay(store_addr, 0.05).await;

    let settings = UplinkSettings { mqttsn_retry_ms: 100, ..Default::default() };
    let stats = Arc::new(UplinkStats::default());
    let url = format!("mqttsn://{relay}");
    tokio::spawn(uplink::run(uplink(&url, &g, settings, Some("correct-horse-battery-staple"), &stats)));
    wait_until("an empty WAL", || g.wal.lock().unwrap().pending().is_empty()).await;
    assert!(stats.resent.load(Ordering::Relaxed) > 0, "the lossy link forced retransmissions");
    let out_of_order = store.inspect(GW, |p| p.meta.out_of_order_batches).unwrap();
    let duplicates = store.inspect(GW, |p| p.meta.duplicate_batches).unwrap();
    println!("batches {} resent {} out of order {out_of_order} duplicates {duplicates}", g.batches, stats.resent.load(Ordering::Relaxed));
    assert_complete(&store, &g);
}

/// Forwards datagrams both ways and counts them, and those that carry the
/// MQTT-SN topic or a batch header in clear.
async fn sniffing_relay(upstream: SocketAddr) -> (SocketAddr, Arc<Mutex<(u64, u64)>>) {
    fn readable(d: &[u8]) -> bool {
        // The PSK identity (the gateway id) is part of the handshake and in
        // clear by design; the topic and batches ("EGB1" magic) must not be.
        d.windows(5).any(|w| w == b"edge/") || d.windows(4).any(|w| w == b"EGB1")
    }
    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    back.connect(upstream).await.unwrap();
    let addr = front.local_addr().unwrap();
    let seen: Arc<Mutex<(u64, u64)>> = Arc::default();
    let client: Arc<Mutex<Option<SocketAddr>>> = Arc::default();
    {
        let (front, back, seen, client) = (front.clone(), back.clone(), seen.clone(), client.clone());
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_536];
            loop {
                let (n, from) = front.recv_from(&mut buf).await.unwrap();
                *client.lock().unwrap() = Some(from);
                {
                    let mut s = seen.lock().unwrap();
                    s.0 += 1;
                    s.1 += readable(&buf[..n]) as u64;
                }
                let _ = back.send(&buf[..n]).await;
            }
        });
    }
    let seen2 = seen.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_536];
        loop {
            let n = back.recv(&mut buf).await.unwrap();
            {
                let mut s = seen2.lock().unwrap();
                s.0 += 1;
                s.1 += readable(&buf[..n]) as u64;
            }
            let to = *client.lock().unwrap();
            if let Some(to) = to {
                let _ = front.send_to(&buf[..n], to).await;
            }
        }
    });
    (addr, seen)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mqttsn_over_dtls_on_a_lossy_link() {
    let dir = tempfile::tempdir().unwrap();
    // 1,400-byte datagrams leave room for the DTLS record overhead.
    let g = fill_wal(dir.path(), BatchConfig { max_events: 11, max_latency_ms: 0, marker_every_ms: Some(250) });
    let tokens = edge_store::parse_tokens(&format!("{GW:016x} correct-horse-battery-staple\n")).unwrap();
    let store = Arc::new(Store::open(dir.path().join("store"), store_cfg()).unwrap().with_tokens(tokens));
    let ep = edge_store::mqttsn::DtlsEndpoint::bind("127.0.0.1:0", store.clone()).await.unwrap();
    let relay = lossy_relay(ep.local_addr(), 0.05).await;
    tokio::spawn(ep.run());
    let (sniffer, sniffed) = sniffing_relay(relay).await;

    let settings = UplinkSettings { mqttsn_retry_ms: 100, ..Default::default() };
    let stats = Arc::new(UplinkStats::default());
    let url = format!("mqttsn+dtls://{sniffer}");
    tokio::spawn(uplink::run(uplink(&url, &g, settings, Some("correct-horse-battery-staple"), &stats)));
    wait_until("an empty WAL", || g.wal.lock().unwrap().pending().is_empty()).await;
    println!("batches {} resent {}", g.batches, stats.resent.load(Ordering::Relaxed));
    assert_complete(&store, &g);
    // Everything on the wire was DTLS: no MQTT-SN topic, no batch in clear.
    let (datagrams, clear) = { let s = sniffed.lock().unwrap(); (s.0, s.1) };
    assert!(datagrams as usize > g.batches, "{datagrams} datagrams");
    assert_eq!(clear, 0, "datagrams with readable MQTT-SN content");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dtls_refuses_a_gateway_with_the_wrong_token() {
    let dir = tempfile::tempdir().unwrap();
    let g = fill_wal(dir.path(), BatchConfig { max_events: 11, max_latency_ms: 0, marker_every_ms: Some(250) });
    let tokens = edge_store::parse_tokens(&format!("{GW:016x} correct-horse-battery-staple\n")).unwrap();
    let store = Arc::new(Store::open(dir.path().join("store"), store_cfg()).unwrap().with_tokens(tokens));
    let ep = edge_store::mqttsn::DtlsEndpoint::bind("127.0.0.1:0", store.clone()).await.unwrap();
    let url = format!("mqttsn+dtls://{}", ep.local_addr());
    tokio::spawn(ep.run());
    let settings = UplinkSettings { mqttsn_retry_ms: 100, ..Default::default() };
    let stats = Arc::new(UplinkStats::default());
    tokio::spawn(uplink::run(uplink(&url, &g, settings, Some("not-the-right-token-at-all"), &stats)));
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(!stats.connected.load(Ordering::Relaxed));
    assert_eq!(stats.acked.load(Ordering::Relaxed), 0);
    assert!(store.inspect(GW, |p| p.log.len()).is_none(), "nothing reached the store");
}
