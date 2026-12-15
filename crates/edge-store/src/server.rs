//! HTTP + WebSocket front end: batch ingest from agents, and the twin API used
//! by the web UI (seek, scrub, timeline, counterfactual replay).

use crate::partition::{IngestOutcome, Partition, PartitionConfig, PartitionMeta};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use edge_common::{Batch, EventKey, StoredEvent};
use edge_twin::replay::{counterfactual, EventLog, Replayer, SeekStats, SnapshotStore};
use edge_twin::{Rules, TwinState};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub struct Store {
    root: PathBuf,
    cfg: PartitionConfig,
    parts: Mutex<BTreeMap<u64, Arc<Mutex<Part>>>>,
    latency: Mutex<Latency>,
}

struct Part {
    p: Partition,
    last_ingest: Instant,
}

#[derive(Default)]
struct Latency {
    samples: VecDeque<i64>,
}

impl Latency {
    const CAP: usize = 8192;
    fn push(&mut self, ns: i64) {
        if self.samples.len() == Self::CAP {
            self.samples.pop_front();
        }
        self.samples.push_back(ns);
    }
    fn summary(&self) -> LatencySummary {
        let mut v: Vec<i64> = self.samples.iter().copied().collect();
        v.sort_unstable();
        let pct = |p: f64| if v.is_empty() { 0.0 } else { v[((v.len() - 1) as f64 * p) as usize] as f64 / 1e6 };
        LatencySummary { samples: v.len(), p50_ms: pct(0.5), p99_ms: pct(0.99), max_ms: pct(1.0) }
    }
}

#[derive(Serialize)]
pub struct LatencySummary {
    pub samples: usize,
    pub p50_ms: f64,
    pub p99_ms: f64,
    pub max_ms: f64,
}

pub fn wall_ns() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos() as u64
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Ack {
    pub ack: u64,
    #[serde(default)]
    pub duplicate: bool,
}

impl Store {
    pub fn open(root: PathBuf, cfg: PartitionConfig) -> std::io::Result<Self> {
        std::fs::create_dir_all(&root)?;
        let mut parts = BTreeMap::new();
        for entry in std::fs::read_dir(&root)? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            if let Some(id) = name.strip_prefix("gw-").and_then(|h| u64::from_str_radix(h, 16).ok()) {
                let p = Partition::open(&root, id, &cfg)?;
                tracing::info!(gateway = format!("{id:016x}"), events = p.log.len(), "opened partition");
                parts.insert(id, Arc::new(Mutex::new(Part { p, last_ingest: Instant::now() })));
            }
        }
        Ok(Self { root, cfg, parts: Mutex::new(parts), latency: Mutex::default() })
    }

    fn part(&self, gw: u64, create: bool) -> std::io::Result<Option<Arc<Mutex<Part>>>> {
        let mut parts = self.parts.lock().unwrap();
        if let Some(p) = parts.get(&gw) {
            return Ok(Some(p.clone()));
        }
        if !create {
            return Ok(None);
        }
        let p = Arc::new(Mutex::new(Part { p: Partition::open(&self.root, gw, &self.cfg)?, last_ingest: Instant::now() }));
        parts.insert(gw, p.clone());
        Ok(Some(p))
    }

    /// Decode, apply and acknowledge one encoded batch.
    pub fn ingest_bytes(&self, bytes: &[u8]) -> anyhow::Result<Ack> {
        let recv = wall_ns();
        let batch = Batch::decode(bytes)?;
        let h = batch.header;
        if h.sent_wall_ns != 0 {
            self.latency.lock().unwrap().push(recv as i64 - h.sent_wall_ns as i64);
        }
        let part = self.part(h.gateway_id, true)?.unwrap();
        let mut part = part.lock().unwrap();
        part.last_ingest = Instant::now();
        let out = part.p.ingest(&batch)?;
        Ok(Ack { ack: h.batch_id, duplicate: out == IngestOutcome::Duplicate })
    }

    /// Commit reorder buffers of gateways that have been quiet for `idle`.
    pub fn flush_idle(&self, idle: Duration) {
        let parts: Vec<_> = self.parts.lock().unwrap().values().cloned().collect();
        for p in parts {
            let mut p = p.lock().unwrap();
            if p.p.pending() > 0 && p.last_ingest.elapsed() >= idle {
                if let Err(e) = p.p.flush(true) {
                    tracing::error!("idle flush failed: {e}");
                }
            }
        }
    }

    /// Run `f` against one gateway's partition (tests, tooling).
    pub fn inspect<T>(&self, gw: u64, f: impl FnOnce(&Partition) -> T) -> Option<T> {
        let part = self.part(gw, false).ok()??;
        let part = part.lock().unwrap();
        Some(f(&part.p))
    }

    pub fn rules(&self) -> &Rules {
        &self.cfg.twin.rules
    }
}

type AppState = Arc<Store>;

pub fn router(store: Arc<Store>) -> Router {
    Router::new()
        .route("/", get(|| async { Html(include_str!("ui.html")) }))
        .route("/ingest", get(ws_ingest))
        .route("/api/ingest", post(http_ingest))
        .route("/api/metrics", get(metrics))
        .route("/api/rules", get(|State(s): State<AppState>| async move { Json(s.rules().clone()) }))
        .route("/api/gateways", get(gateways))
        .route("/api/gateways/{gw}/state", get(state_at))
        .route("/api/gateways/{gw}/timeline", get(timeline))
        .route("/api/gateways/{gw}/events", get(events))
        .route("/api/gateways/{gw}/counterfactual", post(run_counterfactual))
        .with_state(store)
}

struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

impl<E: std::fmt::Display> From<E> for ApiError {
    fn from(e: E) -> Self {
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
    }
}

fn parse_gw(s: &str) -> Result<u64, ApiError> {
    let r = match s.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16),
        None => u64::from_str_radix(s, 16),
    };
    r.map_err(|_| ApiError(StatusCode::BAD_REQUEST, format!("bad gateway id '{s}' (hex)")))
}

/// Run blocking file work for one partition off the async runtime.
async fn with_part<T: Send + 'static>(
    s: AppState,
    gw: u64,
    f: impl FnOnce(&mut Part, &Store) -> Result<T, ApiError> + Send + 'static,
) -> Result<T, ApiError> {
    tokio::task::spawn_blocking(move || {
        let part = s.part(gw, false)?.ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "unknown gateway".into()))?;
        let mut part = part.lock().unwrap();
        f(&mut part, &s)
    })
    .await?
}

async fn ws_ingest(ws: WebSocketUpgrade, State(s): State<AppState>) -> Response {
    ws.on_upgrade(move |socket| ingest_loop(socket, s))
}

async fn ingest_loop(mut socket: WebSocket, s: AppState) {
    while let Some(Ok(msg)) = socket.recv().await {
        let Message::Binary(bytes) = msg else { continue };
        let s2 = s.clone();
        let res = tokio::task::spawn_blocking(move || s2.ingest_bytes(&bytes)).await;
        let reply = match res {
            Ok(Ok(ack)) => serde_json::to_string(&ack).unwrap(),
            Ok(Err(e)) => {
                tracing::warn!("rejected batch: {e}");
                serde_json::json!({ "error": e.to_string() }).to_string()
            }
            Err(e) => serde_json::json!({ "error": e.to_string() }).to_string(),
        };
        if socket.send(Message::Text(reply.into())).await.is_err() {
            break;
        }
    }
}

async fn http_ingest(State(s): State<AppState>, body: axum::body::Bytes) -> Result<Json<Ack>, ApiError> {
    let ack = tokio::task::spawn_blocking(move || s.ingest_bytes(&body))
        .await?
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(ack))
}

#[derive(Serialize)]
struct Metrics {
    sync_latency: LatencySummary,
}

async fn metrics(State(s): State<AppState>) -> Json<Metrics> {
    Json(Metrics { sync_latency: s.latency.lock().unwrap().summary() })
}

#[derive(Serialize)]
struct GatewayInfo {
    id: String,
    events: u64,
    pending: usize,
    first: Option<EventKey>,
    last: Option<EventKey>,
    snapshots: usize,
    meta: PartitionMeta,
}

async fn gateways(State(s): State<AppState>) -> Result<Json<Vec<GatewayInfo>>, ApiError> {
    let out = tokio::task::spawn_blocking(move || -> Result<_, ApiError> {
        let parts: Vec<_> = s.parts.lock().unwrap().iter().map(|(k, v)| (*k, v.clone())).collect();
        let mut out = Vec::new();
        for (id, p) in parts {
            let p = p.lock().unwrap();
            let log = &p.p.log;
            out.push(GatewayInfo {
                id: format!("{id:016x}"),
                events: log.len(),
                pending: p.p.pending(),
                first: log.key_at(0)?,
                last: log.last_key(),
                snapshots: p.p.snaps.indices().len(),
                meta: p.p.meta.clone(),
            });
        }
        Ok(out)
    })
    .await??;
    Ok(Json(out))
}

#[derive(Deserialize)]
struct StateQuery {
    index: Option<u64>,
    epoch: Option<u32>,
    /// Kernel monotonic ns.
    t: Option<u64>,
}

#[derive(Serialize)]
struct StateResponse {
    seek: SeekStats,
    seek_ms: f64,
    len: u64,
    mono_to_wall_ns: i64,
    state: TwinState,
}

async fn state_at(
    State(s): State<AppState>,
    Path(gw): Path<String>,
    Query(q): Query<StateQuery>,
) -> Result<Json<StateResponse>, ApiError> {
    let gw = parse_gw(&gw)?;
    let res = with_part(s, gw, move |part, store| {
        let p = &mut part.p;
        let started = Instant::now();
        let cached = p.cursor.take().unwrap_or_default();
        let mut r = Replayer::with_state(store.cfg.twin.clone(), &p.log, &p.snaps, cached);
        let seek = match (q.index, q.t) {
            (Some(i), _) => r.seek_index(i)?,
            (None, Some(t)) => r.seek_time(q.epoch.unwrap_or(p.meta.epoch), t)?,
            (None, None) => r.seek_index(p.log.len())?,
        };
        let state = r.into_state();
        let seek_ms = started.elapsed().as_secs_f64() * 1e3;
        p.cursor = Some(state.clone());
        Ok(StateResponse { seek, seek_ms, len: p.log.len(), mono_to_wall_ns: p.meta.mono_to_wall_ns, state })
    })
    .await?;
    Ok(Json(res))
}

#[derive(Serialize)]
struct TimelinePoint {
    index: u64,
    key: Option<EventKey>,
    can_frames: u64,
    skb_drops: u64,
    syscall_alerts: u64,
    alerts_total: u64,
}

#[derive(Serialize)]
struct Timeline {
    len: u64,
    first: Option<EventKey>,
    last: Option<EventKey>,
    /// One point per snapshot plus the live head: cumulative counters, so the
    /// UI can draw activity and alert density without scanning the log.
    points: Vec<TimelinePoint>,
    /// Recent alerts at the head (index lets the UI jump straight to them).
    alerts: Vec<edge_twin::Alert>,
}

async fn timeline(State(s): State<AppState>, Path(gw): Path<String>) -> Result<Json<Timeline>, ApiError> {
    let gw = parse_gw(&gw)?;
    let t = with_part(s, gw, |part, _| {
        let p = &part.p;
        let point = |st: &TwinState| TimelinePoint {
            index: st.applied,
            key: st.last_key,
            can_frames: st.counts.can_frames,
            skb_drops: st.counts.skb_drops,
            syscall_alerts: st.counts.syscall_alerts,
            alerts_total: st.derived.alerts_total,
        };
        let mut points = Vec::new();
        for i in p.snaps.indices() {
            points.push(point(&p.snaps.load(i)?));
        }
        let head = p.head();
        if points.last().is_none_or(|l| l.index != head.applied) {
            points.push(point(head));
        }
        Ok(Timeline {
            len: p.log.len(),
            first: p.log.key_at(0)?,
            last: p.log.last_key(),
            points,
            alerts: head.derived.alerts.iter().cloned().collect(),
        })
    })
    .await?;
    Ok(Json(t))
}

#[derive(Deserialize)]
struct EventsQuery {
    from: u64,
    #[serde(default = "default_limit")]
    limit: u64,
}

fn default_limit() -> u64 {
    50
}

#[derive(Serialize)]
pub struct EventView {
    index: u64,
    epoch: u32,
    timestamp_ns: u64,
    seq_id: u64,
    kind: u8,
    flags: u8,
    ifindex: u32,
    pid: u32,
    code: u32,
    data: String,
    /// Destination of a denied `connect()`.
    #[serde(skip_serializing_if = "Option::is_none")]
    dest: Option<String>,
}

impl EventView {
    fn new(index: u64, e: &StoredEvent) -> Self {
        let data = e.ev.data().iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join("");
        Self {
            index,
            epoch: e.epoch,
            timestamp_ns: e.ev.timestamp_ns,
            seq_id: e.ev.seq_id,
            kind: e.ev.kind,
            flags: e.ev.flags,
            ifindex: e.ev.ifindex,
            pid: e.ev.pid,
            code: e.ev.code,
            data,
            dest: (e.ev.kind == edge_common::kind::SYSCALL_ALERT
                && e.ev.flags & edge_common::alert_flags::CONNECT_DENIED != 0)
                .then(|| edge_twin::engine::sockaddr_to_string(&e.ev))
                .flatten(),
        }
    }
}

async fn events(
    State(s): State<AppState>,
    Path(gw): Path<String>,
    Query(q): Query<EventsQuery>,
) -> Result<Json<Vec<EventView>>, ApiError> {
    let gw = parse_gw(&gw)?;
    let v = with_part(s, gw, move |part, _| {
        let mut out = Vec::new();
        let mut i = q.from;
        part.p.log.visit(q.from..q.from + q.limit.min(1000), &mut |e| {
            out.push(EventView::new(i, e));
            i += 1;
        })?;
        Ok(out)
    })
    .await?;
    Ok(Json(v))
}

#[derive(Deserialize)]
struct CounterfactualRequest {
    from: u64,
    to: u64,
    #[serde(default)]
    warmup: u64,
    rules: Rules,
}

async fn run_counterfactual(
    State(s): State<AppState>,
    Path(gw): Path<String>,
    Json(req): Json<CounterfactualRequest>,
) -> Result<Json<edge_twin::CounterfactualReport>, ApiError> {
    let gw = parse_gw(&gw)?;
    let rep = with_part(s, gw, move |part, store| {
        let base = &store.cfg.twin;
        let cand = base.with_rules(req.rules);
        Ok(counterfactual(&part.p.log, &part.p.snaps, req.from..req.to, req.warmup, base, &cand)?)
    })
    .await?;
    Ok(Json(rep))
}
