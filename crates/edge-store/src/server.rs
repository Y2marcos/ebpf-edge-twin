//! HTTP + WebSocket front end: batch ingest from agents, and the twin API used
//! by the web UI (seek, scrub, timeline, counterfactual replay).

use crate::partition::{DiskUsage, IngestOutcome, Partition, PartitionConfig, PartitionMeta, RetentionState};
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
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub struct Store {
    root: PathBuf,
    cfg: PartitionConfig,
    parts: Mutex<BTreeMap<u64, Arc<Mutex<Part>>>>,
    latency: Mutex<Latency>,
    /// gateway id -> secret token. When set, only signed batches from listed
    /// gateways are accepted.
    tokens: Option<BTreeMap<u64, Vec<u8>>>,
    pub(crate) counters: Counters,
    notifier: Option<crate::notify::Notifier>,
    ota: Option<crate::ota::OtaRepo>,
    ota_status: Mutex<crate::ota::OtaStatus>,
    /// Sign-in for the UI and read API (`--auth`); open when `None`.
    auth: Option<Arc<crate::auth::Auth>>,
}

/// Store-wide counters for /metrics.
#[derive(Default)]
pub(crate) struct Counters {
    pub batches_ok: AtomicU64,
    pub rejected_auth: AtomicU64,
    pub rejected_decode: AtomicU64,
    pub out_of_order: AtomicU64,
    pub bytes_in: AtomicU64,
}

/// Outcome of one ingested batch, as seen by a transport.
#[derive(Debug, PartialEq, Eq)]
pub enum Ingested {
    /// Applied, or a retransmission of an applied batch: acknowledge it.
    Ack(Ack),
    /// The batch sent before this one is missing: do not acknowledge.
    OutOfOrder(u64),
}

#[derive(Debug, thiserror::Error)]
pub enum IngestError {
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("bad batch: {0}")]
    Decode(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Parse a tokens file: one `<gateway id hex> <token>` per line, `#` comments.
pub fn parse_tokens(text: &str) -> anyhow::Result<BTreeMap<u64, Vec<u8>>> {
    let mut out = BTreeMap::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let (gw, token) = line
            .split_once(char::is_whitespace)
            .ok_or_else(|| anyhow::anyhow!("tokens line {}: expected '<gateway id> <token>'", i + 1))?;
        let gw = u64::from_str_radix(gw.trim_start_matches("0x"), 16)
            .map_err(|_| anyhow::anyhow!("tokens line {}: bad gateway id '{gw}'", i + 1))?;
        let token = token.trim();
        if token.len() < 16 {
            anyhow::bail!("tokens line {}: token shorter than 16 characters", i + 1);
        }
        out.insert(gw, token.as_bytes().to_vec());
    }
    Ok(out)
}

/// Parse a byte size such as `512M`, `20G` or `1048576` (binary units).
pub fn parse_size(s: &str) -> anyhow::Result<u64> {
    let t = s.trim();
    let (num, mul) = match t.char_indices().find(|(_, c)| c.is_ascii_alphabetic()) {
        Some((i, _)) => {
            let unit = t[i..].to_ascii_uppercase();
            let mul: u64 = match unit.trim_end_matches("IB").trim_end_matches('B') {
                "" => 1,
                "K" => 1 << 10,
                "M" => 1 << 20,
                "G" => 1 << 30,
                "T" => 1 << 40,
                _ => anyhow::bail!("unknown size unit in '{s}' (use K, M, G or T)"),
            };
            (&t[..i], mul)
        }
        None => (t, 1),
    };
    let v: f64 = num.trim().parse().map_err(|_| anyhow::anyhow!("bad size '{s}'"))?;
    if !(v.is_finite() && v > 0.0) {
        anyhow::bail!("size must be positive: '{s}'");
    }
    Ok((v * mul as f64) as u64)
}

/// Parse a duration such as `90s`, `30m`, `12h` or `7d`.
pub fn parse_duration(s: &str) -> anyhow::Result<Duration> {
    let t = s.trim();
    let i = t.find(|c: char| c.is_ascii_alphabetic()).unwrap_or(t.len());
    let v: f64 = t[..i].trim().parse().map_err(|_| anyhow::anyhow!("bad duration '{s}'"))?;
    let unit = match &t[i..] {
        "s" | "" => 1.0,
        "m" | "min" => 60.0,
        "h" => 3_600.0,
        "d" => 86_400.0,
        "w" => 604_800.0,
        u => anyhow::bail!("unknown duration unit '{u}' (use s, m, h, d or w)"),
    };
    if !(v.is_finite() && v > 0.0) {
        anyhow::bail!("duration must be positive: '{s}'");
    }
    Ok(Duration::from_secs_f64(v * unit))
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
        let pct = |p: f64| {
            if v.is_empty() {
                0.0
            } else {
                v[((v.len() - 1) as f64 * p) as usize] as f64 / 1e6
            }
        };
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
        Ok(Self {
            cfg,
            parts: Mutex::new(parts),
            latency: Mutex::default(),
            tokens: None,
            counters: Counters::default(),
            notifier: None,
            ota: None,
            ota_status: Mutex::new(crate::ota::OtaStatus::open(&root)),
            auth: None,
            root,
        })
    }

    /// Require sign-in for the UI and the read API.
    pub fn with_auth(mut self, auth: crate::auth::Auth) -> Self {
        self.auth = Some(Arc::new(auth));
        self
    }

    pub fn auth(&self) -> Option<&Arc<crate::auth::Auth>> {
        self.auth.as_ref()
    }

    /// Serve over-the-air bundles from this directory.
    pub fn with_ota(mut self, repo: crate::ota::OtaRepo) -> Self {
        self.ota = Some(repo);
        self
    }

    /// Send live alerts to Slack, webhooks or email.
    pub fn with_notifier(mut self, n: crate::notify::Notifier) -> Self {
        self.notifier = Some(n);
        self
    }

    pub fn notifier(&self) -> Option<&crate::notify::Notifier> {
        self.notifier.as_ref()
    }

    /// Hand alerts raised since the last call to the notifier.
    fn dispatch(&self, p: &mut Partition) {
        let fresh = p.take_fresh_alerts();
        let Some(n) = &self.notifier else {
            return;
        };
        if fresh.is_empty() {
            return;
        }
        let (gw, arch, m2w) = (p.meta.gateway_id, p.head().arch, p.meta.mono_to_wall_ns);
        let marks = p.marks_slice();
        for a in &fresh {
            n.notify(crate::notify::Notification::new(gw, a, marks, arch, m2w, n.public_url.as_deref()));
        }
    }

    /// The token of one gateway, if a tokens file is loaded and lists it.
    pub fn token(&self, gw: u64) -> Option<Vec<u8>> {
        self.tokens.as_ref()?.get(&gw).cloned()
    }

    pub fn has_tokens(&self) -> bool {
        self.tokens.is_some()
    }

    /// Require signed batches from these gateways only.
    pub fn with_tokens(mut self, tokens: BTreeMap<u64, Vec<u8>>) -> Self {
        self.tokens = Some(tokens);
        self
    }

    fn part(&self, gw: u64, create: bool) -> std::io::Result<Option<Arc<Mutex<Part>>>> {
        let mut parts = self.parts.lock().unwrap();
        if let Some(p) = parts.get(&gw) {
            return Ok(Some(p.clone()));
        }
        if !create {
            return Ok(None);
        }
        let p =
            Arc::new(Mutex::new(Part { p: Partition::open(&self.root, gw, &self.cfg)?, last_ingest: Instant::now() }));
        parts.insert(gw, p.clone());
        Ok(Some(p))
    }

    /// Authenticate, decode and apply one encoded batch.
    pub fn ingest_bytes(&self, bytes: &[u8]) -> Result<Ingested, IngestError> {
        let recv = wall_ns();
        self.counters.bytes_in.fetch_add(bytes.len() as u64, Ordering::Relaxed);
        let batch = match Batch::decode(bytes) {
            Ok(b) => b,
            Err(e) => {
                self.counters.rejected_decode.fetch_add(1, Ordering::Relaxed);
                return Err(IngestError::Decode(e.to_string()));
            }
        };
        let h = batch.header;
        if let Some(tokens) = &self.tokens {
            let fail = |why: String| {
                self.counters.rejected_auth.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(gateway = format!("{:016x}", h.gateway_id), "rejected batch: {why}");
                Err(IngestError::Unauthorized(why))
            };
            let Some(key) = tokens.get(&h.gateway_id) else {
                return fail(format!("unknown gateway {:016x}", h.gateway_id));
            };
            if let Err(e) = Batch::verify(bytes, key) {
                return fail(e.to_string());
            }
        }
        let part = self.part(h.gateway_id, true)?.unwrap();
        let mut part = part.lock().unwrap();
        part.last_ingest = Instant::now();
        let out = part.p.ingest(&batch)?;
        self.dispatch(&mut part.p);
        if out == IngestOutcome::OutOfOrder {
            self.counters.out_of_order.fetch_add(1, Ordering::Relaxed);
            return Ok(Ingested::OutOfOrder(h.batch_id));
        }
        if h.sent_wall_ns != 0 && out != IngestOutcome::Duplicate {
            self.latency.lock().unwrap().push(recv as i64 - h.sent_wall_ns as i64);
        }
        self.counters.batches_ok.fetch_add(1, Ordering::Relaxed);
        // Acks are cumulative: everything up to the last applied batch is in,
        // including batches that were held until this one arrived.
        let ack = part.p.last_batch_id().unwrap_or(h.batch_id);
        Ok(Ingested::Ack(Ack { ack, duplicate: out == IngestOutcome::Duplicate }))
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
                self.dispatch(&mut p.p);
            }
        }
    }

    /// Pack sealed segments and apply the retention policy to every gateway.
    /// Packing runs outside the partition lock (sealed segments never change);
    /// only the swap and the retention run take it.
    pub fn maintain(&self) {
        let parts: Vec<_> = self.parts.lock().unwrap().iter().map(|(k, v)| (*k, v.clone())).collect();
        for (id, p) in parts {
            if self.cfg.retention.pack {
                let jobs = p.lock().unwrap().p.pack_jobs();
                for j in jobs {
                    match crate::log::pack_segment(&j) {
                        Ok(_) => match p.lock().unwrap().p.install_packed(&j) {
                            Ok(Some(saved)) => {
                                tracing::info!(gateway = format!("{id:016x}"), first = j.first, saved, "packed segment")
                            }
                            Ok(None) => {}
                            Err(e) => tracing::error!(gateway = format!("{id:016x}"), "installing packed segment: {e}"),
                        },
                        Err(e) => {
                            let _ = std::fs::remove_file(j.dst.with_extension("lz.tmp"));
                            tracing::error!(gateway = format!("{id:016x}"), first = j.first, "packing segment: {e}");
                        }
                    }
                }
            }
            let mut g = p.lock().unwrap();
            if let Err(e) = g.p.enforce_retention(&self.cfg, SystemTime::now()) {
                tracing::error!(gateway = format!("{id:016x}"), "retention: {e}");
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
        .route("/metrics", get(prometheus))
        .route("/api/rules", get(|State(s): State<AppState>| async move { Json(s.rules().clone()) }))
        .route("/api/syscalls/{arch}", get(syscall_table))
        .route("/api/gateways", get(gateways))
        .route("/api/fleet", get(fleet))
        .route("/api/gateways/{gw}/state", get(state_at))
        .route("/api/gateways/{gw}/timeline", get(timeline))
        .route("/api/gateways/{gw}/events", get(events))
        .route("/api/gateways/{gw}/explain", get(explain_alert))
        .route("/api/gateways/{gw}/counterfactual", post(run_counterfactual))
        .route("/api/notify", get(notify_status))
        .route("/api/ota", get(ota_overview))
        .route("/api/ota/{gw}/manifest", get(ota_manifest))
        .route("/api/ota/{gw}/status", post(ota_report))
        .route("/api/ota/files/{version}/{file}", get(ota_file))
        .route("/api/notify/test", post(notify_test))
        .route("/login", get(login_page).post(login_submit))
        .route("/logout", post(logout))
        .route("/api/me", get(me))
        .layer(axum::middleware::from_fn_with_state(store.clone(), require_login))
        .with_state(store)
}

/// Routes that agents use (authenticated with gateway tokens) or that lead
/// to the sign-in itself.
fn open_route(path: &str) -> bool {
    matches!(path, "/login" | "/logout" | "/ingest" | "/api/ingest") || path.starts_with("/api/ota/")
}

/// Actions with side effects need the operator role; everything else,
/// including counterfactual replays (they change nothing), is for viewers.
fn needs_operator(method: &axum::http::Method, path: &str) -> bool {
    method != axum::http::Method::GET
        && method != axum::http::Method::HEAD
        && !(path.starts_with("/api/gateways/") && path.ends_with("/counterfactual"))
}

async fn require_login(
    State(s): State<AppState>,
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    use axum::http::header;
    let Some(auth) = s.auth.clone() else {
        return next.run(req).await;
    };
    let path = req.uri().path().to_string();
    if open_route(&path) {
        return next.run(req).await;
    }
    let headers = req.headers();
    let principal = match headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        Some(v) => v.strip_prefix("Bearer ").and_then(|t| auth.token(t.trim())),
        None => headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(|c| crate::auth::cookie_value(c, crate::auth::COOKIE))
            .and_then(|v| auth.session(v)),
    };
    let Some(p) = principal else {
        let wants_html = path == "/"
            || headers.get(header::ACCEPT).and_then(|v| v.to_str().ok()).is_some_and(|a| a.contains("text/html"));
        if wants_html && req.method() == axum::http::Method::GET {
            return axum::response::Redirect::to("/login").into_response();
        }
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
            Json(serde_json::json!({ "error": "sign in required" })),
        )
            .into_response();
    };
    // Cookies ride along on cross-site requests; refuse those that change
    // something (SameSite=Strict already stops modern browsers).
    if p.via == "session" && req.method() != axum::http::Method::GET && req.method() != axum::http::Method::HEAD {
        let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
        if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
            if origin.split_once("://").map(|(_, h)| h) != Some(host) {
                return ApiError(StatusCode::FORBIDDEN, "cross-site request refused".into()).into_response();
            }
        }
    }
    if needs_operator(req.method(), &path) && p.role < crate::auth::Role::Operator {
        return ApiError(StatusCode::FORBIDDEN, format!("{} needs the operator role", path)).into_response();
    }
    req.extensions_mut().insert(p);
    next.run(req).await
}

const LOGIN_HTML: &str = include_str!("login.html");

async fn login_page(State(s): State<AppState>, Query(q): Query<BTreeMap<String, String>>) -> Response {
    if s.auth.is_none() {
        return axum::response::Redirect::to("/").into_response();
    }
    let msg = if q.contains_key("error") { "Wrong name or password, or too many attempts. Try again in a minute." } else { "" };
    Html(LOGIN_HTML.replace("{{error}}", msg)).into_response()
}

#[derive(Deserialize)]
struct LoginForm {
    name: String,
    password: String,
}

async fn login_submit(State(s): State<AppState>, axum::Form(f): axum::Form<LoginForm>) -> Response {
    use axum::http::header;
    let Some(auth) = s.auth.clone() else {
        return axum::response::Redirect::to("/").into_response();
    };
    let a = auth.clone();
    let name = f.name.trim().to_string();
    let res = tokio::task::spawn_blocking(move || a.login(&name, &f.password)).await;
    match res {
        Ok(Ok(p)) => {
            tracing::info!(user = p.name, role = p.role.as_str(), "signed in");
            ([(header::SET_COOKIE, auth.session_cookie(&p))], axum::response::Redirect::to("/")).into_response()
        }
        Ok(Err(why)) => {
            tracing::warn!(user = f.name.trim(), "sign-in refused: {why}");
            axum::response::Redirect::to("/login?error=1").into_response()
        }
        Err(e) => ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn logout(State(s): State<AppState>) -> Response {
    match &s.auth {
        Some(a) => ([(axum::http::header::SET_COOKIE, a.clear_cookie())], axum::response::Redirect::to("/login")).into_response(),
        None => axum::response::Redirect::to("/").into_response(),
    }
}

/// Who is signed in (`auth: false` when the store runs without `--auth`).
async fn me(State(s): State<AppState>, p: Option<axum::Extension<crate::auth::Principal>>) -> Json<serde_json::Value> {
    Json(match (&s.auth, p) {
        (None, _) => serde_json::json!({ "auth": false }),
        (Some(_), Some(axum::Extension(p))) => serde_json::json!({ "auth": true, "user": p.name, "role": p.role, "via": p.via }),
        (Some(_), None) => serde_json::json!({ "auth": true }),
    })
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
        let Message::Binary(bytes) = msg else {
            continue;
        };
        let s2 = s.clone();
        let res = tokio::task::spawn_blocking(move || s2.ingest_bytes(&bytes)).await;
        let reply = match res {
            Ok(Ok(Ingested::Ack(ack))) => serde_json::to_string(&ack).unwrap(),
            Ok(Ok(Ingested::OutOfOrder(id))) => {
                serde_json::json!({ "error": format!("batch {id} out of order: resend from the last acknowledged batch") })
                    .to_string()
            }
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
    match tokio::task::spawn_blocking(move || s.ingest_bytes(&body)).await? {
        Ok(Ingested::Ack(ack)) => Ok(Json(ack)),
        Ok(Ingested::OutOfOrder(id)) => Err(ApiError(StatusCode::CONFLICT, format!("batch {id} out of order"))),
        Err(e @ IngestError::Unauthorized(_)) => Err(ApiError(StatusCode::UNAUTHORIZED, e.to_string())),
        Err(e @ IngestError::Decode(_)) => Err(ApiError(StatusCode::BAD_REQUEST, e.to_string())),
        Err(e) => Err(e.into()),
    }
}

#[derive(Serialize)]
struct Metrics {
    sync_latency: LatencySummary,
}

async fn metrics(State(s): State<AppState>) -> Json<Metrics> {
    Json(Metrics { sync_latency: s.latency.lock().unwrap().summary() })
}

/// Prometheus text exposition: store-wide ingest counters and, per gateway,
/// log size, losses reported by the agent, alert totals and freshness.
async fn prometheus(State(s): State<AppState>) -> Result<Response, ApiError> {
    use std::fmt::Write;
    let body = tokio::task::spawn_blocking(move || {
        let mut o = String::new();
        let c = &s.counters;
        let mut metric = |name: &str, kind: &str, help: &str, rows: &[(String, f64)]| {
            let _ = writeln!(o, "# HELP {name} {help}\n# TYPE {name} {kind}");
            for (labels, v) in rows {
                let _ = writeln!(o, "{name}{labels} {v}");
            }
        };
        let one = |v: u64| vec![(String::new(), v as f64)];
        metric(
            "edge_store_batches_total",
            "counter",
            "Batches applied or acknowledged as retransmissions.",
            &one(c.batches_ok.load(Ordering::Relaxed)),
        );
        metric(
            "edge_store_rejected_batches_total",
            "counter",
            "Batches refused, by reason.",
            &[
                ("{reason=\"auth\"}".into(), c.rejected_auth.load(Ordering::Relaxed) as f64),
                ("{reason=\"decode\"}".into(), c.rejected_decode.load(Ordering::Relaxed) as f64),
            ],
        );
        metric(
            "edge_store_out_of_order_batches_total",
            "counter",
            "Batches deferred until their predecessor arrived.",
            &one(c.out_of_order.load(Ordering::Relaxed)),
        );
        metric(
            "edge_store_ingest_bytes_total",
            "counter",
            "Bytes received from agents.",
            &one(c.bytes_in.load(Ordering::Relaxed)),
        );
        let l = s.latency.lock().unwrap().summary();
        metric(
            "edge_store_sync_latency_seconds",
            "gauge",
            "Agent send to store apply latency over the last 8192 batches.",
            &[
                ("{quantile=\"0.5\"}".into(), l.p50_ms / 1e3),
                ("{quantile=\"0.99\"}".into(), l.p99_ms / 1e3),
                ("{quantile=\"1\"}".into(), l.max_ms / 1e3),
            ],
        );

        if let Some(n) = s.notifier() {
            let st = n.status();
            let mut rows = Vec::new();
            for k in &st.sinks {
                for (result, v) in
                    [("sent", k.sent), ("failed", k.failed), ("rate_limited", k.rate_limited), ("queue_full", k.queue_full)]
                {
                    rows.push((format!("{{sink=\"{}\",kind=\"{}\",result=\"{result}\"}}", k.name, k.kind), v as f64));
                }
            }
            metric("edge_store_notifications_total", "counter", "Alert notifications by sink and result.", &rows);
            let per_sink = |f: &dyn Fn(&crate::notify::SinkStatus) -> f64| -> Vec<(String, f64)> {
                st.sinks.iter().map(|k| (format!("{{sink=\"{}\",kind=\"{}\"}}", k.name, k.kind), f(k))).collect()
            };
            metric(
                "edge_store_notification_retries_total",
                "counter",
                "Failed delivery attempts; the notification stays in the outbox and is tried again.",
                &per_sink(&|k| k.retries as f64),
            );
            metric("edge_store_notifications_pending", "gauge", "Notifications waiting in a sink's outbox.", &per_sink(&|k| k.pending as f64));
            metric(
                "edge_store_notifications_oldest_pending_seconds",
                "gauge",
                "Age of the oldest notification waiting in a sink's outbox (0 if none).",
                &per_sink(&|k| k.oldest_pending_secs.unwrap_or(0) as f64),
            );
            metric(
                "edge_store_notifications_folded_total",
                "counter",
                "Repeats of an alert folded into its next notification.",
                &one(st.folded),
            );
        }

        let parts: Vec<_> = s.parts.lock().unwrap().iter().map(|(k, v)| (*k, v.clone())).collect();
        let mut rows: BTreeMap<&str, Vec<(String, f64)>> = BTreeMap::new();
        for (id, p) in parts {
            let p = p.lock().unwrap();
            let (m, head) = (&p.p.meta, p.p.head());
            let lbl = format!("{{gateway=\"{id:016x}\"}}");
            let disk = p.p.disk_usage(s.cfg.retention.max_bytes);
            let last_wall =
                head.last_key.map_or(0.0, |k| (k.timestamp_ns as i128 + m.mono_to_wall_ns as i128) as f64 / 1e9);
            for (name, v) in [
                ("edge_gateway_events_total", p.p.log.len() as f64),
                ("edge_gateway_reorder_pending", p.p.pending() as f64),
                ("edge_gateway_batches_total", m.batches as f64),
                ("edge_gateway_duplicate_batches_total", m.duplicate_batches as f64),
                ("edge_gateway_out_of_order_batches_total", m.out_of_order_batches as f64),
                ("edge_gateway_late_events_total", m.late_events as f64),
                ("edge_gateway_kernel_lost_events", m.kernel_lost as f64),
                ("edge_gateway_shed_events", m.shed as f64),
                ("edge_gateway_epoch", m.epoch as f64),
                ("edge_gateway_snapshots", p.p.snaps.indices().len() as f64),
                ("edge_gateway_can_frames_total", head.counts.can_frames as f64),
                ("edge_gateway_skb_drops_total", head.counts.skb_drops as f64),
                ("edge_gateway_syscall_alerts_total", head.counts.syscall_alerts as f64),
                ("edge_gateway_alerts_total", head.derived.alerts_total as f64),
                ("edge_gateway_last_event_timestamp_seconds", last_wall),
                ("edge_gateway_first_retained_index", p.p.log.first_index() as f64),
                ("edge_gateway_disk_bytes", disk.total_bytes as f64),
                ("edge_gateway_log_bytes", disk.log_bytes as f64),
                ("edge_gateway_disk_budget_bytes", disk.budget_bytes.map_or(f64::NAN, |b| b as f64)),
                ("edge_gateway_retention_dropped_events_total", p.p.retention.dropped_events as f64),
                ("edge_gateway_packed_saved_bytes_total", p.p.retention.packed_saved_bytes as f64),
            ] {
                rows.entry(name).or_default().push((lbl.clone(), v));
            }
        }
        for (name, r) in &rows {
            let kind = if name.ends_with("_total") { "counter" } else { "gauge" };
            metric(name, kind, &gateway_help(name), r);
        }
        o
    })
    .await?;
    Ok(([(axum::http::header::CONTENT_TYPE, "text/plain; version=0.0.4")], body).into_response())
}

fn gateway_help(name: &str) -> String {
    match name {
        "edge_gateway_events_total" => "Events committed to the gateway's log.",
        "edge_gateway_reorder_pending" => "Events waiting in the reorder window.",
        "edge_gateway_batches_total" => "Batches applied.",
        "edge_gateway_duplicate_batches_total" => "Retransmitted batches ignored.",
        "edge_gateway_out_of_order_batches_total" => "Batches deferred until their predecessor arrived.",
        "edge_gateway_late_events_total" => "Events that arrived after the reorder window passed them.",
        "edge_gateway_kernel_lost_events" => "Ring-buffer reserve failures reported by the agent (this epoch).",
        "edge_gateway_shed_events" => "Events shed or dropped from the WAL at the edge (this epoch).",
        "edge_gateway_epoch" => "Probe load epoch.",
        "edge_gateway_snapshots" => "Twin snapshots on disk.",
        "edge_gateway_can_frames_total" => "CAN frames in the log.",
        "edge_gateway_skb_drops_total" => "Kernel packet drops in the log.",
        "edge_gateway_syscall_alerts_total" => "Syscall policy alerts in the log.",
        "edge_gateway_alerts_total" => "Twin alerts raised under the production rules.",
        "edge_gateway_last_event_timestamp_seconds" => "Wall-clock time of the newest committed event.",
        "edge_gateway_first_retained_index" => "First event index still stored after retention.",
        "edge_gateway_disk_bytes" => "Bytes on disk: log segments, snapshots, alerts and late events.",
        "edge_gateway_log_bytes" => "Bytes on disk of the event log segments.",
        "edge_gateway_disk_budget_bytes" => "Per-gateway disk budget (NaN when unlimited).",
        "edge_gateway_retention_dropped_events_total" => "Events removed by retention.",
        "edge_gateway_packed_saved_bytes_total" => "Bytes saved by packing sealed segments.",
        _ => "",
    }
    .to_string()
}

#[derive(Serialize)]
struct GatewayInfo {
    id: String,
    /// One past the newest event index.
    events: u64,
    /// First event index still stored (retention removes older ones).
    first_index: u64,
    pending: usize,
    first: Option<EventKey>,
    last: Option<EventKey>,
    snapshots: usize,
    meta: PartitionMeta,
    disk: DiskUsage,
    retention: RetentionState,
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
                first_index: log.first_index(),
                pending: p.p.pending(),
                first: log.key_at(log.first_index())?,
                last: log.last_key(),
                snapshots: p.p.snaps.indices().len(),
                meta: p.p.meta.clone(),
                disk: p.p.disk_usage(s.cfg.retention.max_bytes),
                retention: p.p.retention.clone(),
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
    first_index: u64,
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
        Ok(StateResponse {
            seek,
            seek_ms,
            len: p.log.len(),
            first_index: p.log.first_index(),
            mono_to_wall_ns: p.meta.mono_to_wall_ns,
            state,
        })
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
    /// First event index still stored.
    first_index: u64,
    first: Option<EventKey>,
    last: Option<EventKey>,
    /// One point per snapshot plus the live head: cumulative counters, so the
    /// UI can draw activity and alert density without scanning the log.
    points: Vec<TimelinePoint>,
    /// Recent alerts at the head (index lets the UI jump straight to them).
    alerts: Vec<edge_twin::Alert>,
    /// Every alert raised over the log (newest `MAX_TIMELINE_MARKS`), for
    /// marking the whole timeline.
    marks: Vec<edge_twin::Alert>,
    marks_total: u64,
    /// Gateway CPU architecture, for naming syscall numbers (`/api/syscalls/{arch}`).
    arch: &'static str,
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
            first_index: p.log.first_index(),
            first: p.log.key_at(p.log.first_index())?,
            last: p.log.last_key(),
            points,
            alerts: head.derived.alerts.iter().cloned().collect(),
            marks: {
                let m = p.marks();
                m.iter().skip(m.len().saturating_sub(MAX_TIMELINE_MARKS)).cloned().collect()
            },
            marks_total: p.marks_total(),
            arch: edge_twin::arch_name(head.arch),
        })
    })
    .await?;
    Ok(Json(t))
}

const MAX_TIMELINE_MARKS: usize = 2_000;

/// A gateway that sent nothing for this long is stale, then offline.
const STALE_AFTER_S: f64 = 10.0;
const OFFLINE_AFTER_S: f64 = 60.0;

#[derive(Serialize)]
struct FleetDrops {
    ifindex: u32,
    total: u64,
    /// Most frequent `enum skb_drop_reason` and its count.
    top_reason: Option<(u32, u64)>,
    /// Usual drops per second learned by the anomaly detector, if any.
    usual_per_s: Option<f64>,
}

#[derive(Serialize)]
struct FleetGateway {
    id: String,
    arch: &'static str,
    /// ok, degraded (data is being lost), stale or offline (nothing arriving).
    health: &'static str,
    /// Why health is not ok.
    issues: Vec<String>,
    /// Conditions the twin currently flags (signals, CAN ids, interfaces).
    active: Vec<String>,
    events: u64,
    events_per_s: f64,
    /// Events per second over the last 60 s, oldest first.
    rate_history: Vec<u64>,
    /// Seconds since the last batch arrived (store clock).
    last_seen_s: Option<f64>,
    epoch: u32,
    kernel_lost: u64,
    shed: u64,
    wal_dropped: u64,
    late_events: u64,
    duplicate_batches: u64,
    out_of_order_batches: u64,
    unexplained_gaps: u64,
    drops: Vec<FleetDrops>,
    alerts_total: u64,
    last_alert: Option<edge_twin::Alert>,
    /// Bytes on disk, and the per-gateway budget if one is set.
    disk_bytes: u64,
    disk_budget_bytes: Option<u64>,
    /// First event index still stored, and events removed by retention.
    first_index: u64,
    dropped_events: u64,
    /// Latest over-the-air update report.
    ota: Option<edge_common::ota::OtaReport>,
}

/// Health and loss counters of every gateway, for the fleet view.
async fn fleet(State(s): State<AppState>) -> Result<Json<Vec<FleetGateway>>, ApiError> {
    let out = tokio::task::spawn_blocking(move || -> Result<_, ApiError> {
        let now = wall_ns();
        let parts: Vec<_> = s.parts.lock().unwrap().iter().map(|(k, v)| (*k, v.clone())).collect();
        let mut out = Vec::new();
        for (id, part) in parts {
            let part = part.lock().unwrap();
            let p = &part.p;
            let head = p.head();
            let d = &head.derived;
            let seen_ns = if p.last_ingest_wall_ns != 0 {
                Some(p.last_ingest_wall_ns)
            } else {
                p.log.last_key().map(|k| (k.timestamp_ns as i64 + p.meta.mono_to_wall_ns) as u64)
            };
            let last_seen_s = seen_ns.map(|t| now.saturating_sub(t) as f64 / 1e9);
            let rate_history = p.ingest_rate(now, 60);
            let events_per_s = rate_history.iter().rev().take(10).sum::<u64>() as f64 / 10.0;
            let unexplained_gaps = head.seq.missing().saturating_sub(head.edge.explained_gaps());

            let mut issues = Vec::new();
            let n = |v: u64| fmt_count(v);
            if head.edge.kernel_lost > 0 {
                issues.push(format!("kernel ring buffer lost {} events this run", n(head.edge.kernel_lost)));
            }
            if head.edge.shed > 0 {
                issues.push(format!("agent shed {} low-priority events under load", n(head.edge.shed)));
            }
            if head.edge.wal_dropped > 0 {
                issues.push(format!("WAL full: {} events dropped while offline", n(head.edge.wal_dropped)));
            }
            if unexplained_gaps > 0 {
                issues.push(format!("{} sequence ids missing without explanation", n(unexplained_gaps)));
            }
            let health = match last_seen_s {
                None => "offline",
                Some(a) if a > OFFLINE_AFTER_S => "offline",
                Some(a) if a > STALE_AFTER_S => "stale",
                _ if !issues.is_empty() => "degraded",
                _ => "ok",
            };
            if let Some(a) = last_seen_s.filter(|&a| a > STALE_AFTER_S) {
                issues.insert(0, format!("no data for {}", fmt_age(a)));
            } else if last_seen_s.is_none() {
                issues.insert(0, "no data since the store started".into());
            }

            let mut active = Vec::new();
            active.extend(d.signals_out_of_range.iter().map(|s| format!("{s} out of range")));
            active.extend(d.signals_anomalous.iter().map(|s| format!("{s} anomalous")));
            active.extend(d.correlations.iter().filter(|(_, c)| c.flagged).map(|(s, _)| format!("{s} disagrees with its peers")));
            active.extend(d.can_timed_out.iter().map(|k| format!("CAN {} silent", can_key_name(*k))));
            for (k, r) in &d.can_rates {
                if r.high {
                    active.push(format!("CAN {} flooding", can_key_name(*k)));
                }
                if r.low {
                    active.push(format!("CAN {} quiet", can_key_name(*k)));
                }
            }
            for (ifx, r) in &d.drop_rates {
                if r.high || d.drop_burst_active.contains(ifx) {
                    active.push(format!("drop burst on if {ifx}"));
                }
            }
            active.dedup();

            let drops = head
                .drops
                .iter()
                .map(|(&ifindex, c)| FleetDrops {
                    ifindex,
                    total: c.total,
                    top_reason: c.by_reason.iter().max_by_key(|(_, &n)| n).map(|(&r, &n)| (r, n)),
                    usual_per_s: s
                        .rules()
                        .anomaly
                        .and_then(|a| Some(a.rate_window_ns as f64 / 1e9).filter(|w| *w > 0.0))
                        .and_then(|w| d.drop_rates.get(&ifindex).filter(|r| r.stats.n > 0).map(|r| r.stats.mean / w)),
                })
                .collect();
            out.push(FleetGateway {
                id: format!("{id:016x}"),
                arch: edge_twin::arch_name(head.arch),
                health,
                issues,
                active,
                events: p.log.len(),
                events_per_s,
                rate_history,
                last_seen_s,
                epoch: p.meta.epoch,
                kernel_lost: head.edge.kernel_lost,
                shed: head.edge.shed,
                wal_dropped: head.edge.wal_dropped,
                late_events: p.meta.late_events,
                duplicate_batches: p.meta.duplicate_batches,
                out_of_order_batches: p.meta.out_of_order_batches,
                unexplained_gaps,
                drops,
                alerts_total: p.marks_total(),
                last_alert: p.marks().back().cloned(),
                disk_bytes: p.disk_usage(None).total_bytes,
                disk_budget_bytes: s.cfg.retention.max_bytes,
                first_index: p.log.first_index(),
                dropped_events: p.retention.dropped_events,
                ota: s.ota_status.lock().unwrap().reports.get(&format!("{id:016x}")).cloned(),
            });
        }
        Ok(out)
    })
    .await??;
    Ok(Json(out))
}

fn can_key_name(k: u32) -> String {
    if k & 0x8000_0000 != 0 {
        format!("0x{:08X}", k & 0x1FFF_FFFF)
    } else {
        format!("0x{k:03X}")
    }
}

fn fmt_count(v: u64) -> String {
    let s = v.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn fmt_age(s: f64) -> String {
    if s < 120.0 {
        format!("{s:.0} s")
    } else if s < 7_200.0 {
        format!("{:.0} min", s / 60.0)
    } else {
        format!("{:.1} h", s / 3_600.0)
    }
}

#[derive(Deserialize)]
struct ExplainQuery {
    /// Log index of the event that raised the alert.
    index: u64,
    /// Alert tag (`signal_anomaly`, ...); the first alert at `index` if absent.
    tag: Option<String>,
    /// How far before the origin to look for related and context alerts.
    #[serde(default = "default_lookback")]
    lookback_ms: u64,
}

fn default_lookback() -> u64 {
    10_000
}

#[derive(Serialize)]
struct ExplainResponse {
    #[serde(flatten)]
    explanation: edge_twin::Explanation,
    /// Kernel time between the origin and the alert.
    lead_ns: u64,
}

/// Root-cause hint for one alert: where its episode (and the chain of related
/// alerts before it) began, plus other alerts shortly before.
async fn explain_alert(
    State(s): State<AppState>,
    Path(gw): Path<String>,
    Query(q): Query<ExplainQuery>,
) -> Result<Json<ExplainResponse>, ApiError> {
    let gw = parse_gw(&gw)?;
    let res = with_part(s, gw, move |part, _| {
        let marks: Vec<edge_twin::Alert> = part.p.marks().iter().cloned().collect();
        let target = marks
            .iter()
            .rposition(|a| a.index == q.index && q.tag.as_deref().is_none_or(|t| t == a.kind.tag()))
            .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, format!("no alert at event {}", q.index)))?;
        let e = edge_twin::explain(&marks, target, q.lookback_ms * 1_000_000).expect("target exists");
        Ok(ExplainResponse { lead_ns: e.alert.key.timestamp_ns.saturating_sub(e.origin.timestamp_ns), explanation: e })
    })
    .await?;
    Ok(Json(res))
}

fn ota_repo(s: &Store) -> Result<&crate::ota::OtaRepo, ApiError> {
    s.ota.as_ref().ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "no --ota-dir configured".into()))
}

#[derive(Serialize)]
struct OtaOverview {
    bundles: Vec<crate::ota::BundleInfo>,
    /// Latest report of each gateway.
    gateways: BTreeMap<String, edge_common::ota::OtaReport>,
}

async fn ota_overview(State(s): State<AppState>) -> Result<Json<OtaOverview>, ApiError> {
    let gateways = s.ota_status.lock().unwrap().reports.clone();
    let bundles = match &s.ota {
        Some(_) => tokio::task::spawn_blocking(move || ota_repo(&s).map(|r| r.bundles().iter().map(Into::into).collect()))
            .await??,
        None => Vec::new(),
    };
    Ok(Json(OtaOverview { bundles, gateways }))
}

/// Newest signed bundle for this gateway (204 when there is none).
async fn ota_manifest(State(s): State<AppState>, Path(gw): Path<String>) -> Result<Response, ApiError> {
    let gw = parse_gw(&gw)?;
    let b = tokio::task::spawn_blocking(move || ota_repo(&s).map(|r| r.latest_for(gw))).await??;
    Ok(match b {
        Some(b) => Json(b.signed).into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    })
}

async fn ota_file(State(s): State<AppState>, Path((version, file)): Path<(u64, String)>) -> Result<Response, ApiError> {
    let data = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, ApiError> {
        ota_repo(&s)?.file(version, &file).map_err(|e| ApiError(StatusCode::NOT_FOUND, e.to_string()))
    })
    .await??;
    Ok(([(axum::http::header::CONTENT_TYPE, "application/octet-stream")], data).into_response())
}

/// A gateway reports the outcome of an update, signed with its token.
async fn ota_report(
    State(s): State<AppState>,
    Path(gw): Path<String>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Result<StatusCode, ApiError> {
    let id = parse_gw(&gw)?;
    if let Some(tokens) = &s.tokens {
        let key = tokens.get(&id).ok_or_else(|| ApiError(StatusCode::UNAUTHORIZED, "unknown gateway".into()))?;
        let mac = headers.get(edge_common::ota::MAC_HEADER).and_then(|v| v.to_str().ok()).unwrap_or("");
        if !edge_common::ota::verify_body_mac(key, &body, mac) {
            return Err(ApiError(StatusCode::UNAUTHORIZED, "bad signature".into()));
        }
    }
    let r: edge_common::ota::OtaReport =
        serde_json::from_slice(&body).map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?;
    if parse_gw(&r.gateway)? != id {
        return Err(ApiError(StatusCode::BAD_REQUEST, "report is for another gateway".into()));
    }
    tracing::info!(gateway = %r.gateway, version = r.version, state = ?r.state, detail = %r.detail, "OTA report");
    s.ota_status.lock().unwrap().record(r)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn notify_status(State(s): State<AppState>) -> Result<Json<crate::notify::NotifyStatus>, ApiError> {
    let n = s.notifier().ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "no --alerts file configured".into()))?;
    Ok(Json(n.status()))
}

/// Send a test notification to every sink (the newest alert of any gateway,
/// or a made-up one when there is none yet).
async fn notify_test(State(s): State<AppState>) -> Result<Json<serde_json::Value>, ApiError> {
    let s2 = s.clone();
    let note = tokio::task::spawn_blocking(move || {
        let parts: Vec<_> = s2.parts.lock().unwrap().values().cloned().collect();
        let mut best: Option<crate::notify::Notification> = None;
        for p in parts {
            let mut p = p.lock().unwrap();
            let Some(a) = p.p.marks().back().cloned() else { continue };
            let (gw, arch, m2w) = (p.p.meta.gateway_id, p.p.head().arch, p.p.meta.mono_to_wall_ns);
            let url = s2.notifier().and_then(|n| n.public_url.clone());
            let n = crate::notify::Notification::new(gw, &a, p.p.marks_slice(), arch, m2w, url.as_deref());
            if best.as_ref().is_none_or(|b| n.event_wall_ns > b.event_wall_ns) {
                best = Some(n);
            }
        }
        best.unwrap_or_else(|| {
            let a = edge_twin::Alert::new(EventKey::default(), 0, edge_twin::AlertKind::KernelLoss { lost: 0 }, None);
            crate::notify::Notification::new(0, &a, std::slice::from_ref(&a), 0, wall_ns() as i64, None)
        })
    })
    .await?;
    let n = s.notifier().ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "no --alerts file configured".into()))?;
    let sinks = n.status().sinks.len();
    n.notify(crate::notify::Notification { test: true, ..note });
    Ok(Json(serde_json::json!({ "queued_for_sinks": sinks })))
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
    /// Syscall name of a syscall alert, when the gateway's architecture is known.
    #[serde(skip_serializing_if = "Option::is_none")]
    syscall: Option<&'static str>,
}

impl EventView {
    fn new(index: u64, e: &StoredEvent, arch: u8) -> Self {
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
            syscall: (e.ev.kind == edge_common::kind::SYSCALL_ALERT)
                .then(|| edge_twin::syscall_name(arch, e.ev.code))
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
        let from = q.from.max(part.p.log.first_index());
        let mut i = from;
        let arch = part.p.head().arch;
        part.p.log.visit(from..from + q.limit.min(1000), &mut |e| {
            out.push(EventView::new(i, e, arch));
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

/// Syscall number -> name for one architecture ("x86_64" or "aarch64").
async fn syscall_table(Path(arch): Path<String>) -> Result<Json<BTreeMap<u32, &'static str>>, ApiError> {
    let code = match arch.as_str() {
        "x86_64" => edge_common::arch::X86_64,
        "aarch64" => edge_common::arch::AARCH64,
        _ => return Err(ApiError(StatusCode::NOT_FOUND, format!("no syscall table for '{arch}'"))),
    };
    Ok(Json((0..1024).filter_map(|nr| edge_twin::syscall_name(code, nr).map(|n| (nr, n))).collect()))
}
