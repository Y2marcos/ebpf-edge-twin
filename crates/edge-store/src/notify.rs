//! Alert notifications: Slack, generic webhooks and email.
//!
//! Alerts raised live by the production rules (not replays) are turned into
//! [`Notification`]s that carry the plain-text description, the root-cause
//! hint and a link into the twin UI. A fan-out task folds repeats of the same
//! alert, then hands each notification to every sink whose filters match.
//! Each sink has its own queue, rate limit and retry loop, so a slow mail
//! server never delays Slack.
//!
//! Notifications wait in a per-sink outbox until they are delivered: one
//! JSON file each under `<data>/outbox/<sink>/`, retried oldest first with a
//! growing delay, so an outage of Slack or the mail relay, or a restart of the
//! store, loses nothing. Entries older than `keep_undelivered_hours` are given
//! up. Delivery is at least once: a crash between a successful send and the
//! removal of its file sends it again after the restart.
//!
//! Configured with `edge-store --alerts alerts.toml`:
//!
//! ```toml
//! public_url = "https://twin.example.com"   # links in notifications
//! repeat_after_secs = 300                  # fold repeats of one alert
//!
//! [[sink]]
//! kind = "slack"
//! url = "${SLACK_WEBHOOK_URL}"            # ${VAR} reads the environment
//! tags = ["signal_anomaly", "connect_denied"]
//!
//! [[sink]]
//! kind = "webhook"
//! url = "https://ops.example.com/edge-alerts"
//! secret = "${WEBHOOK_SECRET}"            # X-Edge-Twin-Signature: sha256=<hmac>
//!
//! [[sink]]
//! kind = "email"
//! smtp = "smtp.example.com:587"
//! tls = "starttls"                        # or "tls" (port 465) or "none"
//! username = "twin@example.com"
//! password = "${SMTP_PASSWORD}"
//! from = "Edge twin <twin@example.com>"
//! to = ["oncall@example.com"]
//! gateways = ["00c0ffee00000002"]
//! ```

use anyhow::{anyhow, bail, Context};
use edge_twin::Alert;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertsConfig {
    /// Base URL of this store's web UI, for "open in the twin" links.
    pub public_url: Option<String>,
    /// Repeats of one alert (same gateway, kind and subject) within this many
    /// seconds are counted and mentioned in the next notification instead.
    #[serde(default = "default_repeat")]
    pub repeat_after_secs: u64,
    #[serde(default, rename = "sink")]
    pub sinks: Vec<SinkConfig>,
    /// Undelivered notifications are retried for this long, then given up.
    #[serde(default = "default_keep_hours")]
    pub keep_undelivered_hours: u64,
    /// Most notifications waiting per sink; beyond it the oldest is given up.
    #[serde(default = "default_max_queued")]
    pub max_queued: usize,
}

fn default_repeat() -> u64 {
    300
}

fn default_keep_hours() -> u64 {
    24
}

fn default_max_queued() -> usize {
    10_000
}

fn default_rate() -> u32 {
    20
}

#[derive(Clone, Debug, Deserialize)]
pub struct SinkConfig {
    /// Shown in logs and metrics (default: the kind and its position).
    pub name: Option<String>,
    #[serde(flatten)]
    pub kind: SinkKind,
    /// Only these alert tags (`signal_anomaly`, `connect_denied`, ...); all if empty.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Never these alert tags.
    #[serde(default)]
    pub exclude_tags: Vec<String>,
    /// Only these gateways (hex ids); all if empty.
    #[serde(default)]
    pub gateways: Vec<String>,
    /// Notifications beyond this rate are dropped (and counted).
    #[serde(default = "default_rate")]
    pub max_per_minute: u32,
    /// First retry delay; it grows fourfold after each failure, up to
    /// `max_retry_delay_secs`, and starts over after a success.
    #[serde(default = "default_retry_ms")]
    pub retry_delay_ms: u64,
    #[serde(default = "default_max_retry_secs")]
    pub max_retry_delay_secs: u64,
}

fn default_retry_ms() -> u64 {
    2_000
}

fn default_max_retry_secs() -> u64 {
    300
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum SinkKind {
    /// Slack incoming webhook.
    Slack { url: String },
    /// POST of the notification as JSON.
    Webhook {
        url: String,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        /// HMAC-SHA256 key: the body's MAC goes in `X-Edge-Twin-Signature`.
        secret: Option<String>,
    },
    /// Plain-text email over SMTP.
    Email {
        /// `host` or `host:port` (default port from `tls`: 587, 465 or 25).
        smtp: String,
        #[serde(default)]
        tls: SmtpTls,
        username: Option<String>,
        password: Option<String>,
        from: String,
        to: Vec<String>,
    },
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SmtpTls {
    /// Upgrade a plain connection with STARTTLS (required).
    #[default]
    Starttls,
    /// TLS from the first byte (SMTPS).
    Tls,
    /// No encryption (local relays and tests only).
    None,
}

/// Replace `${NAME}` with the environment variable `NAME`.
pub fn expand_env(s: &str) -> anyhow::Result<String> {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find("${") {
        out.push_str(&rest[..i]);
        let end = rest[i..].find('}').ok_or_else(|| anyhow!("unclosed ${{ in '{s}'"))? + i;
        let name = &rest[i + 2..end];
        out.push_str(&std::env::var(name).with_context(|| format!("environment variable {name} is not set"))?);
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

impl AlertsConfig {
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let mut cfg: AlertsConfig = toml::from_str(text)?;
        if cfg.keep_undelivered_hours == 0 || cfg.max_queued == 0 {
            bail!("keep_undelivered_hours and max_queued must be at least 1");
        }
        let mut names = std::collections::BTreeSet::new();
        for (i, s) in cfg.sinks.iter().enumerate() {
            if !names.insert(sink_name(s, i)) {
                bail!("two sinks are named '{}': each needs its own name (it also names its outbox)", sink_name(s, i));
            }
        }
        for (i, s) in cfg.sinks.iter_mut().enumerate() {
            let what = || format!("sink {} ({})", i + 1, s.name.clone().unwrap_or_default());
            match &mut s.kind {
                SinkKind::Slack { url } => *url = expand_env(url).with_context(what)?,
                SinkKind::Webhook { url, headers, secret } => {
                    *url = expand_env(url).with_context(what)?;
                    for v in headers.values_mut() {
                        *v = expand_env(v).with_context(what)?;
                    }
                    if let Some(sec) = secret {
                        *sec = expand_env(sec).with_context(what)?;
                    }
                }
                SinkKind::Email { smtp, username, password, from, to, .. } => {
                    *smtp = expand_env(smtp).with_context(what)?;
                    if let Some(u) = username {
                        *u = expand_env(u).with_context(what)?;
                    }
                    if let Some(p) = password {
                        *p = expand_env(p).with_context(what)?;
                    }
                    if to.is_empty() {
                        bail!("{}: email sink needs at least one address in 'to'", what());
                    }
                    from.parse::<lettre::message::Mailbox>().with_context(|| format!("{}: bad 'from'", what()))?;
                    for t in to.iter() {
                        t.parse::<lettre::message::Mailbox>().with_context(|| format!("{}: bad 'to' {t}", what()))?;
                    }
                }
            }
            if let SinkKind::Slack { url } | SinkKind::Webhook { url, .. } = &s.kind {
                let u = url::Url::parse(url).with_context(|| format!("{}: bad url", what()))?;
                if !matches!(u.scheme(), "http" | "https") {
                    bail!("{}: url must be http or https", what());
                }
            }
        }
        Ok(cfg)
    }
}

/// Where an alert's story began (the root-cause hint).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RootCause {
    /// Log index of the first event of the episode.
    pub index: u64,
    pub timestamp_ns: u64,
    /// Kernel time from the origin to the alert.
    pub lead_ms: f64,
    /// "EngineData.CoolantTemp first moved away from its usual values".
    pub summary: String,
    /// Title of the alert whose episode began at the origin.
    pub origin_title: String,
    /// Related alerts about the same thing, origin first.
    pub linked: Vec<String>,
}

/// One alert, ready to send.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Notification {
    pub gateway: String,
    pub tag: String,
    pub title: String,
    pub detail: String,
    pub entity: String,
    /// Wall-clock time of the event that raised the alert (agent clock).
    pub event_wall_ns: i64,
    pub alert: Alert,
    pub root_cause: Option<RootCause>,
    /// Link to the alert in the twin UI, if `public_url` is set.
    pub url: Option<String>,
    /// Repeats of this alert folded into this notification.
    pub repeats: u64,
    /// True for `POST /api/notify/test`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub test: bool,
}

impl Notification {
    /// Build from a live alert; `marks` are the gateway's alerts so far
    /// (ending with `alert`), for the root-cause hint.
    pub fn new(gateway: u64, alert: &Alert, marks: &[Alert], arch: u8, mono_to_wall_ns: i64, public_url: Option<&str>) -> Self {
        let (title, detail) = edge_twin::describe(alert, arch);
        let gw = format!("{gateway:016x}");
        let tag = alert.kind.tag();
        let root_cause = marks
            .iter()
            .rposition(|a| a.index == alert.index && a.kind == alert.kind)
            .and_then(|i| edge_twin::explain(marks, i, 10_000_000_000))
            .map(|e| RootCause {
                index: e.origin.index,
                timestamp_ns: e.origin.timestamp_ns,
                lead_ms: alert.key.timestamp_ns.saturating_sub(e.origin.timestamp_ns) as f64 / 1e6,
                summary: edge_twin::onset_text(&e.origin_alert),
                origin_title: edge_twin::describe(&e.origin_alert, arch).0,
                linked: e.chain.iter().map(|a| edge_twin::describe(a, arch).0).collect(),
            });
        Notification {
            url: public_url.map(|u| format!("{}/#twin/{gw}/{}/{tag}", u.trim_end_matches('/'), alert.index)),
            gateway: gw,
            tag: tag.into(),
            title,
            detail,
            entity: alert.kind.entity(),
            event_wall_ns: alert.key.timestamp_ns as i64 + mono_to_wall_ns,
            alert: alert.clone(),
            root_cause,
            repeats: 0,
            test: false,
        }
    }

    fn fold_key(&self) -> (String, String, String) {
        (self.gateway.clone(), self.tag.clone(), self.alert.kind.subject())
    }

    fn when(&self) -> String {
        let secs = self.event_wall_ns.div_euclid(1_000_000_000);
        let ms = self.event_wall_ns.rem_euclid(1_000_000_000) / 1_000_000;
        // Civil date from days since 1970-01-01 (proleptic Gregorian).
        let days = secs.div_euclid(86_400);
        let sod = secs.rem_euclid(86_400);
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = yoe + era * 400 + (m <= 2) as i64;
        format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}.{ms:03} UTC", sod / 3600, sod % 3600 / 60, sod % 60)
    }

    /// Lines shared by Slack and email.
    fn lines(&self) -> Vec<String> {
        let mut l = vec![format!("{}: {}", self.title, self.detail)];
        l.push(format!("Gateway {}, event #{} at {}", self.gateway, self.alert.index, self.when()));
        if let Some(rc) = &self.root_cause {
            if rc.index < self.alert.index {
                l.push(format!(
                    "Probably began {} earlier at event #{}: {}.",
                    fmt_lead(rc.lead_ms),
                    rc.index,
                    rc.summary
                ));
            } else {
                l.push(format!("Began at this event: {}.", rc.summary));
            }
            if rc.linked.len() > 1 {
                l.push(format!("Linked alerts: {}.", rc.linked.join(", ")));
            }
        }
        if self.repeats > 0 {
            l.push(format!("Raised {} more times since the last notification.", self.repeats));
        }
        l
    }

    pub fn slack_body(&self) -> serde_json::Value {
        let mut text = format!("*{}* on gateway `{}`\n{}", self.title, self.gateway, self.detail);
        for line in &self.lines()[1..] {
            text.push('\n');
            text.push_str(line);
        }
        if let Some(u) = &self.url {
            text.push_str(&format!("\n<{u}|Open in the twin>"));
        }
        if self.test {
            text = format!("Test notification from edge-store.\n{text}");
        }
        serde_json::json!({ "text": text })
    }

    pub fn email(&self) -> (String, String) {
        let subject = format!(
            "{}[edge-twin] {} on {}: {}",
            if self.test { "TEST " } else { "" },
            self.title,
            self.gateway,
            self.entity
        );
        let mut body = self.lines().join("\n\n");
        if let Some(u) = &self.url {
            body.push_str(&format!("\n\nOpen in the twin: {u}"));
        }
        body.push_str("\n\n-- \nSent by edge-store. Configure notifications in its --alerts file.\n");
        (subject, body)
    }
}

fn fmt_lead(ms: f64) -> String {
    if ms >= 1_000.0 {
        format!("{:.1} s", ms / 1e3)
    } else {
        format!("{ms:.0} ms")
    }
}

/// Counters of one sink, for `/api/notify` and `/metrics`.
#[derive(Default)]
pub struct SinkStats {
    pub sent: AtomicU64,
    /// Given up: older than `keep_undelivered_hours`, pushed out of a full
    /// outbox, or a test notification that failed three times.
    pub failed: AtomicU64,
    /// Failed delivery attempts (each is retried).
    pub retries: AtomicU64,
    pub rate_limited: AtomicU64,
    pub queue_full: AtomicU64,
    /// Waiting in the outbox.
    pub pending: AtomicU64,
    /// When the oldest waiting notification was queued (unix ms, 0 if none).
    pub oldest_pending_ms: AtomicU64,
    pub last_error: Mutex<Option<String>>,
}

#[derive(Serialize)]
pub struct SinkStatus {
    pub name: String,
    pub kind: &'static str,
    pub sent: u64,
    pub failed: u64,
    pub retries: u64,
    pub rate_limited: u64,
    pub queue_full: u64,
    pub pending: u64,
    /// Age of the oldest waiting notification.
    pub oldest_pending_secs: Option<u64>,
    pub last_error: Option<String>,
}

#[derive(Serialize)]
pub struct NotifyStatus {
    pub sinks: Vec<SinkStatus>,
    /// Repeats folded into later notifications.
    pub folded: u64,
    /// Alerts dropped because the dispatcher was behind.
    pub dropped: u64,
}

struct SinkHandle {
    name: String,
    kind: &'static str,
    cfg: SinkConfig,
    tx: mpsc::Sender<Notification>,
    stats: Arc<SinkStats>,
}

pub struct Notifier {
    tx: mpsc::Sender<Notification>,
    sinks: Arc<Vec<SinkHandle>>,
    folded: Arc<AtomicU64>,
    dropped: AtomicU64,
    pub public_url: Option<String>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

fn kind_name(k: &SinkKind) -> &'static str {
    match k {
        SinkKind::Slack { .. } => "slack",
        SinkKind::Webhook { .. } => "webhook",
        SinkKind::Email { .. } => "email",
    }
}

fn sink_name(s: &SinkConfig, i: usize) -> String {
    s.name.clone().unwrap_or_else(|| format!("{}-{}", kind_name(&s.kind), i + 1))
}

impl Notifier {
    /// Start the dispatcher and one worker per sink (needs a tokio runtime).
    /// With `outbox`, undelivered notifications are kept in
    /// `<outbox>/<sink name>/` and survive restarts; without it they wait in
    /// memory only.
    pub fn start(cfg: AlertsConfig, outbox: Option<&Path>) -> anyhow::Result<Self> {
        let mut sinks = Vec::new();
        let mut tasks = Vec::new();
        let keep = Duration::from_secs(cfg.keep_undelivered_hours * 3600);
        for (i, s) in cfg.sinks.iter().enumerate() {
            let kind = kind_name(&s.kind);
            let name = sink_name(s, i);
            let dir = outbox.map(|o| o.join(file_safe(&name)));
            let ob = Outbox::open(dir.clone()).with_context(|| format!("opening the outbox of sink {name}"))?;
            if !ob.q.is_empty() {
                tracing::info!(sink = name, pending = ob.q.len(), "undelivered notifications from before the restart");
            }
            let (tx, rx) = mpsc::channel(256);
            let stats = Arc::new(SinkStats::default());
            let w = Worker { name: name.clone(), cfg: s.clone(), stats: stats.clone(), outbox: ob, keep, max_queued: cfg.max_queued };
            tasks.push(tokio::spawn(w.run(rx)));
            sinks.push(SinkHandle { name, kind, cfg: s.clone(), tx, stats });
        }
        let sinks = Arc::new(sinks);
        let (tx, rx) = mpsc::channel(4096);
        let folded = Arc::new(AtomicU64::new(0));
        tasks.push(tokio::spawn(fan_out(rx, sinks.clone(), Duration::from_secs(cfg.repeat_after_secs), folded.clone())));
        Ok(Notifier { tx, sinks, folded, dropped: AtomicU64::new(0), public_url: cfg.public_url, tasks })
    }

    /// Stop the workers after the notification in hand (tests, shutdown).
    /// Whatever is still undelivered stays in the outbox for the next start.
    pub async fn close(self) {
        let Notifier { tx, sinks, tasks, .. } = self;
        drop(tx);
        drop(sinks);
        for t in tasks {
            let _ = t.await;
        }
    }

    /// Queue a notification; never blocks ingest.
    pub fn notify(&self, n: Notification) {
        if self.tx.try_send(n).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn status(&self) -> NotifyStatus {
        NotifyStatus {
            sinks: self
                .sinks
                .iter()
                .map(|s| SinkStatus {
                    name: s.name.clone(),
                    kind: s.kind,
                    sent: s.stats.sent.load(Ordering::Relaxed),
                    failed: s.stats.failed.load(Ordering::Relaxed),
                    retries: s.stats.retries.load(Ordering::Relaxed),
                    rate_limited: s.stats.rate_limited.load(Ordering::Relaxed),
                    queue_full: s.stats.queue_full.load(Ordering::Relaxed),
                    pending: s.stats.pending.load(Ordering::Relaxed),
                    oldest_pending_secs: match s.stats.oldest_pending_ms.load(Ordering::Relaxed) {
                        0 => None,
                        t => Some(unix_ms().saturating_sub(t) / 1000),
                    },
                    last_error: s.stats.last_error.lock().unwrap().clone(),
                })
                .collect(),
            folded: self.folded.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
        }
    }
}

fn wants(cfg: &SinkConfig, n: &Notification) -> bool {
    if n.test {
        return true;
    }
    (cfg.tags.is_empty() || cfg.tags.iter().any(|t| t == &n.tag))
        && !cfg.exclude_tags.iter().any(|t| t == &n.tag)
        && (cfg.gateways.is_empty() || cfg.gateways.iter().any(|g| g.trim_start_matches("0x").eq_ignore_ascii_case(&n.gateway)))
}

async fn fan_out(
    mut rx: mpsc::Receiver<Notification>,
    sinks: Arc<Vec<SinkHandle>>,
    repeat_after: Duration,
    folded: Arc<AtomicU64>,
) {
    // Fold key -> (last sent, repeats since).
    let mut last: HashMap<(String, String, String), (Instant, u64)> = HashMap::new();
    while let Some(mut n) = rx.recv().await {
        if !n.test {
            let now = Instant::now();
            match last.get_mut(&n.fold_key()) {
                Some((at, reps)) if now.duration_since(*at) < repeat_after => {
                    *reps += 1;
                    folded.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                Some((at, reps)) => {
                    n.repeats = std::mem::take(reps);
                    *at = now;
                }
                None => {
                    last.insert(n.fold_key(), (now, 0));
                }
            }
            if last.len() > 50_000 {
                last.retain(|_, (at, _)| now.duration_since(*at) < repeat_after);
            }
        }
        for s in sinks.iter().filter(|s| wants(&s.cfg, &n)) {
            if s.tx.try_send(n.clone()).is_err() {
                s.stats.queue_full.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

fn unix_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// A sink name as a directory name.
fn file_safe(name: &str) -> String {
    name.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') { c } else { '_' }).collect()
}

/// One waiting notification, as stored in its outbox file.
#[derive(Serialize, Deserialize)]
struct Queued {
    queued_unix_ms: u64,
    notification: Notification,
}

/// A sink's undelivered notifications, oldest first, mirrored to one file
/// each (`<seq>.json`, written to a temporary name, synced and renamed).
struct Outbox {
    dir: Option<PathBuf>,
    q: VecDeque<(u64, Queued)>,
    next_seq: u64,
}

impl Outbox {
    fn open(dir: Option<PathBuf>) -> anyhow::Result<Self> {
        let mut q = Vec::new();
        if let Some(d) = &dir {
            std::fs::create_dir_all(d)?;
            for e in std::fs::read_dir(d)? {
                let path = e?.path();
                let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
                if name.ends_with(".tmp") {
                    let _ = std::fs::remove_file(&path);
                    continue;
                }
                let Some(seq) = name.strip_suffix(".json").and_then(|n| n.parse::<u64>().ok()) else { continue };
                match std::fs::read(&path).map_err(anyhow::Error::from).and_then(|b| Ok(serde_json::from_slice::<Queued>(&b)?)) {
                    Ok(item) => q.push((seq, item)),
                    Err(e) => {
                        tracing::error!(file = %path.display(), "unreadable outbox entry, set aside as .bad: {e:#}");
                        let _ = std::fs::rename(&path, path.with_extension("bad"));
                    }
                }
            }
        }
        q.sort_by_key(|(seq, _)| *seq);
        let next_seq = q.last().map_or(1, |(seq, _)| seq + 1);
        Ok(Outbox { dir, q: q.into(), next_seq })
    }

    async fn push(&mut self, item: Queued) {
        let seq = self.next_seq;
        self.next_seq += 1;
        if let Some(d) = &self.dir {
            let path = d.join(format!("{seq:020}.json"));
            let res = match serde_json::to_vec(&item) {
                Ok(body) => tokio::task::spawn_blocking(move || -> std::io::Result<()> {
                    use std::io::Write;
                    let tmp = path.with_extension("tmp");
                    let mut f = std::fs::File::create(&tmp)?;
                    f.write_all(&body)?;
                    f.sync_all()?;
                    std::fs::rename(&tmp, &path)
                })
                .await
                .map_err(anyhow::Error::from)
                .and_then(|r| Ok(r?)),
                Err(e) => Err(e.into()),
            };
            if let Err(e) = res {
                tracing::error!(dir = %d.display(), "could not save a notification to the outbox (kept in memory): {e:#}");
            }
        }
        self.q.push_back((seq, item));
    }

    fn pop_front(&mut self) -> Option<Queued> {
        let (seq, item) = self.q.pop_front()?;
        if let Some(d) = &self.dir {
            let path = d.join(format!("{seq:020}.json"));
            if let Err(e) = std::fs::remove_file(&path) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    tracing::error!(file = %path.display(), "could not remove a delivered notification: {e}");
                }
            }
        }
        Some(item)
    }
}

/// One sink: rate limit, outbox, delivery with backoff.
struct Worker {
    name: String,
    cfg: SinkConfig,
    stats: Arc<SinkStats>,
    outbox: Outbox,
    keep: Duration,
    max_queued: usize,
}

impl Worker {
    fn publish(&self) {
        self.stats.pending.store(self.outbox.q.len() as u64, Ordering::Relaxed);
        self.stats.oldest_pending_ms.store(self.outbox.q.front().map_or(0, |(_, q)| q.queued_unix_ms), Ordering::Relaxed);
    }

    fn give_up(&mut self, why: &str) {
        if let Some(item) = self.outbox.pop_front() {
            self.stats.failed.fetch_add(1, Ordering::Relaxed);
            tracing::error!(sink = self.name, alert = item.notification.title, "notification given up: {why}");
        }
    }

    async fn run(mut self, mut rx: mpsc::Receiver<Notification>) {
        // Token bucket: max_per_minute tokens, refilled continuously.
        let cap = self.cfg.max_per_minute.max(1) as f64;
        let mut tokens = cap;
        let mut refilled = Instant::now();
        let base = Duration::from_millis(self.cfg.retry_delay_ms.max(1));
        let max_delay = Duration::from_secs(self.cfg.max_retry_delay_secs.max(1)).max(base);
        let mut delay = base;
        let mut next_try = tokio::time::Instant::now();
        let mut failures = 0u32;
        loop {
            let keep_ms = self.keep.as_millis() as u64;
            while self.outbox.q.front().is_some_and(|(_, q)| unix_ms().saturating_sub(q.queued_unix_ms) > keep_ms) {
                self.give_up("not delivered within keep_undelivered_hours");
            }
            self.publish();
            let waiting = !self.outbox.q.is_empty();
            tokio::select! {
                m = rx.recv() => {
                    let Some(n) = m else {
                        // Shutting down: what is left stays in the outbox.
                        return;
                    };
                    let now = Instant::now();
                    tokens = (tokens + now.duration_since(refilled).as_secs_f64() * cap / 60.0).min(cap);
                    refilled = now;
                    if tokens < 1.0 && !n.test {
                        if self.stats.rate_limited.fetch_add(1, Ordering::Relaxed) == 0 {
                            tracing::warn!(sink = self.name, "notification rate limit reached; dropping until it recovers");
                        }
                        continue;
                    }
                    tokens -= 1.0;
                    if n.test {
                        // Tests report now whether the sink works; they are
                        // not kept for later.
                        self.send_test(&n).await;
                        continue;
                    }
                    if self.outbox.q.len() >= self.max_queued {
                        self.give_up("the outbox is full (max_queued)");
                    }
                    self.outbox.push(Queued { queued_unix_ms: unix_ms(), notification: n }).await;
                }
                _ = tokio::time::sleep_until(next_try), if waiting => {
                    let n = &self.outbox.q.front().expect("waiting").1.notification;
                    match deliver(&self.cfg.kind, n).await {
                        Ok(()) => {
                            if failures > 0 {
                                tracing::info!(sink = self.name, failures, "notification delivered after retries");
                            }
                            self.outbox.pop_front();
                            self.stats.sent.fetch_add(1, Ordering::Relaxed);
                            failures = 0;
                            delay = base;
                        }
                        Err(e) => {
                            failures += 1;
                            self.stats.retries.fetch_add(1, Ordering::Relaxed);
                            *self.stats.last_error.lock().unwrap() = Some(format!("{e:#}"));
                            if failures <= 3 || failures.is_power_of_two() {
                                tracing::warn!(sink = self.name, failures, pending = self.outbox.q.len(), retry_in = ?delay, "notification failed: {e:#}");
                            }
                            next_try = tokio::time::Instant::now() + delay;
                            delay = (delay * 4).min(max_delay);
                        }
                    }
                }
            }
        }
    }

    /// A test notification: three attempts, then counted as failed.
    async fn send_test(&self, n: &Notification) {
        let mut delay = Duration::from_millis(self.cfg.retry_delay_ms);
        for attempt in 1..=3 {
            match deliver(&self.cfg.kind, n).await {
                Ok(()) => {
                    self.stats.sent.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                Err(e) => {
                    *self.stats.last_error.lock().unwrap() = Some(format!("{e:#}"));
                    if attempt == 3 {
                        tracing::error!(sink = self.name, "test notification failed: {e:#}");
                        self.stats.failed.fetch_add(1, Ordering::Relaxed);
                    } else {
                        self.stats.retries.fetch_add(1, Ordering::Relaxed);
                        tokio::time::sleep(delay).await;
                        delay *= 4;
                    }
                }
            }
        }
    }
}

async fn deliver(kind: &SinkKind, n: &Notification) -> anyhow::Result<()> {
    match kind {
        SinkKind::Slack { url } => {
            let body = serde_json::to_vec(&n.slack_body())?;
            http_post(url, &[], "application/json", &body).await
        }
        SinkKind::Webhook { url, headers, secret } => {
            let body = serde_json::to_vec(n)?;
            let mut h: Vec<(String, String)> = headers.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            if let Some(key) = secret {
                h.push(("X-Edge-Twin-Signature".into(), format!("sha256={}", hmac_hex(key.as_bytes(), &body))));
            }
            http_post(url, &h, "application/json", &body).await
        }
        SinkKind::Email { smtp, tls, username, password, from, to } => {
            send_email(smtp, *tls, username.as_deref(), password.as_deref(), from, to, n).await
        }
    }
}

/// Hex HMAC-SHA256 of `body` (the webhook signature).
pub fn hmac_hex(key: &[u8], body: &[u8]) -> String {
    use hmac::{Hmac, Mac};
    let mut m = Hmac::<sha2::Sha256>::new_from_slice(key).expect("any key length");
    m.update(body);
    m.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

fn tls_client() -> Arc<rustls::ClientConfig> {
    let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("default TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// Minimal HTTP/1.1 POST (one request per connection); 2xx is success.
pub async fn http_post(url: &str, headers: &[(String, String)], content_type: &str, body: &[u8]) -> anyhow::Result<()> {
    let u = url::Url::parse(url)?;
    let host = u.host_str().ok_or_else(|| anyhow!("no host in {url}"))?.to_string();
    let port = u.port_or_known_default().ok_or_else(|| anyhow!("no port for {url}"))?;
    let mut path = u.path().to_string();
    if let Some(q) = u.query() {
        path.push('?');
        path.push_str(q);
    }
    let host_hdr = match u.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.clone(),
    };
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: edge-store/{}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        env!("CARGO_PKG_VERSION"),
        body.len()
    );
    for (k, v) in headers {
        if k.contains(['\r', '\n']) || v.contains(['\r', '\n']) {
            bail!("header {k} contains a line break");
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    let fut = async {
        let tcp = tokio::net::TcpStream::connect((host.as_str(), port)).await?;
        let status = if u.scheme() == "https" {
            let name = rustls::pki_types::ServerName::try_from(host.clone())?;
            let mut tls = tokio_rustls::TlsConnector::from(tls_client()).connect(name, tcp).await?;
            exchange(&mut tls, req.as_bytes(), body).await?
        } else {
            let mut tcp = tcp;
            exchange(&mut tcp, req.as_bytes(), body).await?
        };
        if !(200..300).contains(&status.0) {
            bail!("HTTP {} from {host}: {}", status.0, status.1);
        }
        Ok(())
    };
    tokio::time::timeout(Duration::from_secs(15), fut).await.map_err(|_| anyhow!("timed out posting to {host}"))?
}

async fn exchange<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    s: &mut S,
    head: &[u8],
    body: &[u8],
) -> anyhow::Result<(u16, String)> {
    s.write_all(head).await?;
    s.write_all(body).await?;
    s.flush().await?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    // Read the status line and a little of the body (for error messages).
    while buf.len() < 4096 {
        let n = s.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() > 512 {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let line = text.lines().next().ok_or_else(|| anyhow!("empty HTTP response"))?;
    let code = line.split_whitespace().nth(1).and_then(|c| c.parse().ok()).ok_or_else(|| anyhow!("bad status line '{line}'"))?;
    let body = text.split_once("\r\n\r\n").map(|(_, b)| b.chars().take(200).collect()).unwrap_or_default();
    Ok((code, body))
}

async fn send_email(
    smtp: &str,
    tls: SmtpTls,
    username: Option<&str>,
    password: Option<&str>,
    from: &str,
    to: &[String],
    n: &Notification,
) -> anyhow::Result<()> {
    use lettre::message::header::ContentType;
    use lettre::transport::smtp::authentication::Credentials;
    use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
    let (host, port) = match smtp.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().context("bad SMTP port")?),
        None => (
            smtp.to_string(),
            match tls {
                SmtpTls::Starttls => 587,
                SmtpTls::Tls => 465,
                SmtpTls::None => 25,
            },
        ),
    };
    let mut b = match tls {
        SmtpTls::Starttls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&host)?,
        SmtpTls::Tls => AsyncSmtpTransport::<Tokio1Executor>::relay(&host)?,
        SmtpTls::None => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&host),
    }
    .port(port)
    .timeout(Some(Duration::from_secs(20)));
    if let Some(u) = username {
        b = b.credentials(Credentials::new(u.to_string(), password.unwrap_or_default().to_string()));
    }
    let (subject, body) = n.email();
    let mut m = Message::builder().from(from.parse()?).subject(subject).header(ContentType::TEXT_PLAIN);
    for t in to {
        m = m.to(t.parse()?);
    }
    b.build().send(m.body(body)?).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use edge_twin::{Alert, AlertKind, Onset};
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::net::TcpListener;

    fn alert(index: u64, ts: u64, onset: Option<Onset>) -> Alert {
        Alert::new(
            edge_common::EventKey { epoch: 1, timestamp_ns: ts, seq_id: index },
            index,
            AlertKind::SignalOutOfRange {
                signal: "EngineData.CoolantTemp".into(),
                value: 111.0,
                min: -40.0,
                max: 110.0,
                can_key: 0x123,
            },
            onset,
        )
    }

    /// HTTP server that records request bodies and headers.
    async fn http_sink(status: u16) -> (String, mpsc::Receiver<(String, Vec<u8>)>) {
        http_sink_switch(Arc::new(std::sync::atomic::AtomicU16::new(status))).await
    }

    /// The same, answering with whatever status `status` holds at the time.
    async fn http_sink_switch(status: Arc<std::sync::atomic::AtomicU16>) -> (String, mpsc::Receiver<(String, Vec<u8>)>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (tx, rx) = mpsc::channel(16);
        tokio::spawn(async move {
            loop {
                let (s, _) = l.accept().await.unwrap();
                let tx = tx.clone();
                let status = status.load(Ordering::Relaxed);
                tokio::spawn(async move {
                    let mut r = BufReader::new(s);
                    let mut head = String::new();
                    let mut len = 0;
                    loop {
                        let mut line = String::new();
                        r.read_line(&mut line).await.unwrap();
                        if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                            len = v.trim().parse().unwrap();
                        }
                        head.push_str(&line);
                        if line == "\r\n" {
                            break;
                        }
                    }
                    let mut body = vec![0; len];
                    r.read_exact(&mut body).await.unwrap();
                    let reply = format!("HTTP/1.1 {status} X\r\nContent-Length: 2\r\n\r\nok");
                    r.get_mut().write_all(reply.as_bytes()).await.unwrap();
                    tx.send((head, body)).await.unwrap();
                });
            }
        });
        (format!("http://{addr}/hook?x=1"), rx)
    }

    /// SMTP server that accepts one message and records it.
    async fn smtp_sink() -> (String, mpsc::Receiver<String>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let mut r = BufReader::new(s);
            r.get_mut().write_all(b"220 test ESMTP\r\n").await.unwrap();
            let mut transcript = String::new();
            let mut in_data = false;
            loop {
                let mut line = String::new();
                if r.read_line(&mut line).await.unwrap() == 0 {
                    break;
                }
                transcript.push_str(&line);
                let reply: &[u8] = if in_data {
                    if line == ".\r\n" {
                        in_data = false;
                        b"250 queued\r\n"
                    } else {
                        continue;
                    }
                } else {
                    match line.get(..4).unwrap_or("").to_ascii_uppercase().as_str() {
                        "EHLO" => b"250-test\r\n250 AUTH PLAIN LOGIN\r\n",
                        "DATA" => {
                            in_data = true;
                            b"354 go ahead\r\n"
                        }
                        "QUIT" => {
                            r.get_mut().write_all(b"221 bye\r\n").await.unwrap();
                            break;
                        }
                        "AUTH" => b"235 ok\r\n",
                        _ => b"250 ok\r\n",
                    }
                };
                r.get_mut().write_all(reply).await.unwrap();
            }
            tx.send(transcript).await.unwrap();
        });
        (addr.to_string(), rx)
    }

    #[tokio::test]
    async fn webhook_slack_and_email_receive_the_alert_with_its_root_cause() {
        let (hook_url, mut hook_rx) = http_sink(200).await;
        let (slack_url, mut slack_rx) = http_sink(200).await;
        let (smtp, mut mail_rx) = smtp_sink().await;
        let text = format!(
            r#"
            public_url = "https://twin.example.com/"
            repeat_after_secs = 300
            [[sink]]
            kind = "webhook"
            url = "{hook_url}"
            secret = "s3cret"
            headers = {{ "X-Team" = "ops" }}
            [[sink]]
            kind = "slack"
            url = "{slack_url}"
            tags = ["signal_out_of_range"]
            [[sink]]
            kind = "email"
            smtp = "{smtp}"
            tls = "none"
            username = "twin"
            password = "pw"
            from = "Edge twin <twin@example.com>"
            to = ["oncall@example.com"]
            [[sink]]
            kind = "slack"
            name = "never"
            url = "{slack_url}"
            gateways = ["0000000000000099"]
            "#
        );
        let cfg = AlertsConfig::parse(&text).unwrap();
        let n = Notifier::start(cfg, None).unwrap();
        let began = Onset { index: 900, timestamp_ns: 1_000_000_000 };
        let marks = vec![alert(1_000, 3_200_000_000, Some(began))];
        let note = Notification::new(0x2, &marks[0], &marks, 0, 1_700_000_000_000_000_000, n.public_url.as_deref());
        n.notify(note.clone());
        // A repeat inside the fold window is counted, not sent.
        n.notify(note);

        let (head, body) = tokio::time::timeout(Duration::from_secs(10), hook_rx.recv()).await.unwrap().unwrap();
        assert!(head.starts_with("POST /hook?x=1 HTTP/1.1"), "{head}");
        assert!(head.contains("X-Team: ops"));
        let sig = format!("X-Edge-Twin-Signature: sha256={}", hmac_hex(b"s3cret", &body));
        assert!(head.contains(&sig), "{head}");
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["gateway"], "0000000000000002");
        assert_eq!(v["tag"], "signal_out_of_range");
        assert_eq!(v["root_cause"]["index"], 900);
        assert_eq!(v["root_cause"]["lead_ms"], 2200.0);
        assert_eq!(v["url"], "https://twin.example.com/#twin/0000000000000002/1000/signal_out_of_range");

        let (_, body) = tokio::time::timeout(Duration::from_secs(10), slack_rx.recv()).await.unwrap().unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let t = v["text"].as_str().unwrap();
        assert!(t.starts_with("*Signal out of range* on gateway `0000000000000002`"), "{t}");
        assert!(t.contains("Probably began 2.2 s earlier at event #900: EngineData.CoolantTemp first moved away"), "{t}");
        assert!(t.contains("2023-11-14 22:13:23.200 UTC"), "{t}");

        let mail = tokio::time::timeout(Duration::from_secs(10), mail_rx.recv()).await.unwrap().unwrap();
        assert!(mail.contains("MAIL FROM:<twin@example.com>"), "{mail}");
        assert!(mail.contains("RCPT TO:<oncall@example.com>"), "{mail}");
        let unfolded = mail.replace("\r\n ", " ");
        assert!(unfolded.contains("Subject: [edge-twin] Signal out of range on 0000000000000002: EngineData.CoolantTemp"), "{mail}");
        assert!(mail.contains("Probably began 2.2 s earlier"), "{mail}");

        tokio::time::sleep(Duration::from_millis(200)).await;
        let st = n.status();
        assert_eq!(st.folded, 1);
        let sent: Vec<u64> = st.sinks.iter().map(|s| s.sent).collect();
        assert_eq!(sent, vec![1, 1, 1, 0], "the gateway filter kept the last sink quiet");
        assert!(slack_rx.try_recv().is_err());
    }

    async fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
        for _ in 0..200 {
            if f() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("timed out waiting for {what}");
    }

    fn webhook_cfg(url: &str) -> AlertsConfig {
        AlertsConfig::parse(&format!(
            "repeat_after_secs = 0\n[[sink]]\nname = \"ops hook\"\nkind = \"webhook\"\nurl = \"{url}\"\nretry_delay_ms = 20\nmax_retry_delay_secs = 1\n"
        ))
        .unwrap()
    }

    fn titled(index: u64) -> Notification {
        let a = alert(index, index * 10, None);
        Notification::new(1, &a, std::slice::from_ref(&a), 0, 0, None)
    }

    #[tokio::test]
    async fn alerts_wait_for_a_sink_that_is_down_and_arrive_in_order() {
        let status = Arc::new(std::sync::atomic::AtomicU16::new(503));
        let (url, mut rx) = http_sink_switch(status.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let n = Notifier::start(webhook_cfg(&url), Some(dir.path())).unwrap();
        for i in 1..=3 {
            n.notify(titled(i));
        }
        // The first is tried and retried; the others wait behind it, on disk.
        for _ in 0..3 {
            tokio::time::timeout(Duration::from_secs(10), rx.recv()).await.unwrap().unwrap();
        }
        wait_for("three pending, three failures", || n.status().sinks[0].pending == 3 && n.status().sinks[0].retries >= 3).await;
        let files = std::fs::read_dir(dir.path().join("ops_hook")).unwrap().count();
        assert_eq!(files, 3, "one file per waiting notification");
        let s = &n.status().sinks[0];
        assert_eq!((s.sent, s.failed), (0, 0), "nothing is given up while it is retried");
        assert!(s.last_error.as_deref().unwrap().contains("HTTP 503"), "{:?}", s.last_error);
        assert!(s.oldest_pending_secs.is_some());

        // The sink comes back: everything arrives, oldest first.
        status.store(200, Ordering::Relaxed);
        let mut got = Vec::new();
        while got.len() < 3 {
            let (_, body) = tokio::time::timeout(Duration::from_secs(10), rx.recv()).await.unwrap().unwrap();
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let i = v["alert"]["index"].as_u64().unwrap();
            if got.last() != Some(&i) {
                got.push(i);
            }
        }
        assert_eq!(got, vec![1, 2, 3]);
        wait_for("outbox drained", || n.status().sinks[0].pending == 0).await;
        assert_eq!(n.status().sinks[0].sent, 3);
        assert_eq!(std::fs::read_dir(dir.path().join("ops_hook")).unwrap().count(), 0);
        n.close().await;
    }

    #[tokio::test]
    async fn undelivered_alerts_survive_a_restart() {
        let status = Arc::new(std::sync::atomic::AtomicU16::new(500));
        let (url, mut rx) = http_sink_switch(status.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let n = Notifier::start(webhook_cfg(&url), Some(dir.path())).unwrap();
        n.notify(titled(7));
        n.notify(titled(8));
        tokio::time::timeout(Duration::from_secs(10), rx.recv()).await.unwrap().unwrap();
        wait_for("two pending", || n.status().sinks[0].pending == 2).await;
        n.close().await;
        // A torn write from the crash is ignored, a corrupt entry set aside.
        std::fs::write(dir.path().join("ops_hook/00000000000000000009.tmp"), b"{").unwrap();
        std::fs::write(dir.path().join("ops_hook/00000000000000000010.json"), b"not json").unwrap();

        // The store starts again and the sink is up: both are delivered
        // without being raised again.
        status.store(200, Ordering::Relaxed);
        while rx.try_recv().is_ok() {}
        let n = Notifier::start(webhook_cfg(&url), Some(dir.path())).unwrap();
        let mut got = Vec::new();
        while got.len() < 2 {
            let (_, body) = tokio::time::timeout(Duration::from_secs(10), rx.recv()).await.unwrap().unwrap();
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let i = v["alert"]["index"].as_u64().unwrap();
            if got.last() != Some(&i) {
                got.push(i);
            }
        }
        assert_eq!(got, vec![7, 8]);
        wait_for("delivered", || n.status().sinks[0].sent == 2).await;
        let left: Vec<String> =
            std::fs::read_dir(dir.path().join("ops_hook")).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(left, vec!["00000000000000000010.bad".to_string()]);
        n.close().await;
    }

    #[tokio::test]
    async fn old_or_excess_alerts_are_given_up() {
        let (url, _rx) = http_sink(500).await;
        let mut cfg = webhook_cfg(&url);
        cfg.max_queued = 2;
        let n = Notifier::start(cfg, None).unwrap();
        for i in 1..=4 {
            n.notify(titled(i));
        }
        wait_for("two given up", || n.status().sinks[0].failed == 2).await;
        assert_eq!(n.status().sinks[0].pending, 2);
        n.close().await;

        // Entries older than keep_undelivered_hours are dropped on start.
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().join("ops_hook");
        std::fs::create_dir_all(&d).unwrap();
        let stale = Queued { queued_unix_ms: unix_ms() - 25 * 3600 * 1000, notification: titled(1) };
        std::fs::write(d.join("00000000000000000001.json"), serde_json::to_vec(&stale).unwrap()).unwrap();
        let n = Notifier::start(webhook_cfg(&url), Some(dir.path())).unwrap();
        wait_for("stale entry given up", || n.status().sinks[0].failed == 1).await;
        assert_eq!(n.status().sinks[0].pending, 0);
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 0);
        n.close().await;
    }

    #[tokio::test]
    async fn test_notifications_report_failure_without_waiting() {
        let (url, mut rx) = http_sink(500).await;
        let dir = tempfile::tempdir().unwrap();
        let n = Notifier::start(webhook_cfg(&url), Some(dir.path())).unwrap();
        n.notify(Notification { test: true, ..titled(5) });
        for _ in 0..3 {
            tokio::time::timeout(Duration::from_secs(10), rx.recv()).await.unwrap().unwrap();
        }
        wait_for("test failed", || n.status().sinks[0].failed == 1).await;
        let s = &n.status().sinks[0];
        assert_eq!((s.sent, s.pending), (0, 0));
        assert!(s.last_error.as_deref().unwrap().contains("HTTP 500"));
        assert_eq!(std::fs::read_dir(dir.path().join("ops_hook")).unwrap().count(), 0, "tests are not kept");
        n.close().await;
    }

    #[test]
    fn config_checks_and_env_expansion() {
        // Only this test touches the variable.
        std::env::set_var("EDGE_TEST_HOOK", "https://hooks.example.com/T/B/x");
        let c = AlertsConfig::parse("[[sink]]\nkind = \"slack\"\nurl = \"${EDGE_TEST_HOOK}\"\n").unwrap();
        assert!(matches!(&c.sinks[0].kind, SinkKind::Slack { url } if url == "https://hooks.example.com/T/B/x"));
        assert!(AlertsConfig::parse("[[sink]]\nkind = \"slack\"\nurl = \"${EDGE_TEST_UNSET_VAR}\"\n").is_err());
        assert!(AlertsConfig::parse("[[sink]]\nkind = \"slack\"\nurl = \"ftp://x\"\n").is_err());
        assert!(AlertsConfig::parse("[[sink]]\nkind = \"email\"\nsmtp = \"x\"\nfrom = \"a@b.c\"\nto = []\n").is_err());
        assert!(AlertsConfig::parse("[[sink]]\nkind = \"pager\"\n").is_err());
        let twice = "[[sink]]\nname = \"a\"\nkind = \"slack\"\nurl = \"https://x\"\n[[sink]]\nname = \"a\"\nkind = \"slack\"\nurl = \"https://y\"\n";
        assert!(AlertsConfig::parse(twice).unwrap_err().to_string().contains("two sinks are named 'a'"));
        assert!(AlertsConfig::parse("keep_undelivered_hours = 0\n").is_err());
    }
}
