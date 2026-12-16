use anyhow::Context;
use clap::Parser;
use edge_store::{parse_duration, parse_size, parse_tokens, router, PartitionConfig, Retention, Store};
use edge_twin::replay::SnapshotPolicy;
use edge_twin::{Dbc, Rules, Twin};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// Event store + time-travel twin server.
#[derive(Parser)]
struct Args {
    /// Address for agent ingest (WebSocket /ingest, POST /api/ingest) and the UI.
    #[arg(long, default_value = "0.0.0.0:7070")]
    listen: String,
    /// Data directory (one sub-directory per gateway).
    #[arg(long, default_value = "./data")]
    data: PathBuf,
    /// DBC file for CAN signal decoding (default: built-in sample).
    #[arg(long)]
    dbc: Option<PathBuf>,
    /// Production anomaly rules, JSON (default: built-in sample).
    #[arg(long)]
    rules: Option<PathBuf>,
    /// Reorder window in kernel-time milliseconds.
    #[arg(long, default_value_t = 50)]
    reorder_window_ms: u64,
    #[arg(long, default_value_t = 10_000)]
    snapshot_every_events: u64,
    #[arg(long, default_value_t = 30)]
    snapshot_every_secs: u64,
    /// Skip fsync (faster, but an acknowledged batch can be lost on power loss).
    #[arg(long)]
    no_fsync: bool,
    /// Gateway tokens: one `<gateway id hex> <token>` per line. When given,
    /// only batches signed by a listed gateway with its own token are accepted.
    #[arg(long)]
    tokens: Option<PathBuf>,
    /// PEM certificate chain: serve HTTPS and WSS instead of plain HTTP.
    #[arg(long, requires = "tls_key")]
    tls_cert: Option<PathBuf>,
    /// PEM private key for --tls-cert.
    #[arg(long, requires = "tls_cert")]
    tls_key: Option<PathBuf>,
    /// Also accept agents over MQTT-SN (UDP) on this address, e.g. 0.0.0.0:1884.
    #[arg(long)]
    mqttsn_listen: Option<String>,
    /// Also accept agents over MQTT-SN inside DTLS 1.2 (encrypted, PSK from
    /// the gateway tokens; needs --tokens) on this address, e.g. 0.0.0.0:1885.
    #[arg(long, requires = "tokens")]
    mqttsn_dtls_listen: Option<String>,
    /// Disk budget per gateway (log, snapshots, alerts), e.g. 2G or 500M.
    /// When exceeded, the oldest log segments are removed; the twin state at
    /// the new first event is kept as a snapshot.
    #[arg(long, value_parser = parse_size)]
    retain_bytes: Option<u64>,
    /// Remove log segments whose newest event was written longer ago than
    /// this, e.g. 30d or 12h.
    #[arg(long, value_parser = parse_duration)]
    retain_for: Option<Duration>,
    /// Keep sealed segments uncompressed (they are LZ4-packed by default).
    #[arg(long)]
    no_pack: bool,
    /// Events per log segment, the unit of packing and retention.
    #[arg(long, default_value_t = edge_store::log::DEFAULT_SEGMENT_EVENTS)]
    segment_events: u64,
    /// Alert notifications (Slack, webhooks, email): a TOML file, see
    /// deploy/alerts.example.toml.
    #[arg(long)]
    alerts: Option<PathBuf>,
    /// Serve over-the-air bundles (probes and rules) published here with
    /// `edge-ota publish`.
    #[arg(long)]
    ota_dir: Option<PathBuf>,
    /// Users and API tokens for the web UI and the read API (TOML, see
    /// deploy/auth.example.toml; make entries with edge-auth). Without it,
    /// anyone who can reach the store can read everything.
    #[arg(long)]
    auth: Option<PathBuf>,
    /// Mark session cookies Secure. Implied by --tls-cert; set it when a TLS
    /// reverse proxy serves the store.
    #[arg(long)]
    secure_cookie: bool,
    /// How often packing and retention run, in seconds.
    #[arg(long, default_value_t = 10)]
    maintain_secs: u64,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let args = Args::parse();
    let dbc_text = match &args.dbc {
        Some(p) => std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?,
        None => edge_twin::SAMPLE_DBC.to_string(),
    };
    let rules: Rules = match &args.rules {
        Some(p) => serde_json::from_slice(&std::fs::read(p)?).with_context(|| format!("parsing {}", p.display()))?,
        None => serde_json::from_str(edge_twin::SAMPLE_RULES)?,
    };
    let cfg = PartitionConfig {
        twin: Twin::new(Dbc::parse(&dbc_text)?, rules),
        policy: SnapshotPolicy {
            every_events: args.snapshot_every_events,
            every_ns: args.snapshot_every_secs * 1_000_000_000,
        },
        reorder_window_ns: args.reorder_window_ms * 1_000_000,
        durable: !args.no_fsync,
        segment_events: args.segment_events.max(1),
        retention: Retention { max_bytes: args.retain_bytes, max_age: args.retain_for, pack: !args.no_pack },
    };
    if let Some(b) = args.retain_bytes {
        tracing::info!(budget_bytes = b, "per-gateway disk budget");
    }
    let mut store = Store::open(args.data.clone(), cfg)?;
    match &args.tokens {
        Some(p) => {
            let t = parse_tokens(&std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?)?;
            tracing::info!(gateways = t.len(), "ingest requires signed batches");
            store = store.with_tokens(t);
        }
        None => tracing::warn!("no --tokens file: any client can write to the store"),
    }
    if let Some(d) = &args.ota_dir {
        let repo = edge_store::ota::OtaRepo::open(d).with_context(|| format!("opening {}", d.display()))?;
        tracing::info!(dir = %d.display(), bundles = repo.bundles().len(), "serving OTA bundles");
        store = store.with_ota(repo);
    }
    if let Some(p) = &args.alerts {
        let text = std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?;
        let cfg = edge_store::notify::AlertsConfig::parse(&text).with_context(|| format!("parsing {}", p.display()))?;
        tracing::info!(sinks = cfg.sinks.len(), "alert notifications enabled");
        let outbox = args.data.join("outbox");
        store = store.with_notifier(edge_store::notify::Notifier::start(cfg, Some(&outbox))?);
    }
    match &args.auth {
        Some(p) => {
            let tls = args.tls_cert.is_some();
            let auth = edge_store::auth::Auth::load(p, &args.data, tls || args.secure_cookie)?;
            tracing::info!(file = %p.display(), "sign-in required for the UI and the read API");
            if !tls && !args.secure_cookie {
                tracing::warn!("--auth without --tls-cert: passwords and session cookies cross the network in clear unless a TLS proxy is in front (then add --secure-cookie)");
            }
            store = store.with_auth(auth);
        }
        None => tracing::warn!("no --auth file: the UI and the read API are open to anyone who can reach the store"),
    }
    let store = Arc::new(store);

    if let Some(auth) = store.auth().cloned() {
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(5));
            loop {
                tick.tick().await;
                let a = auth.clone();
                let _ = tokio::task::spawn_blocking(move || a.reload_if_changed()).await;
            }
        });
    }

    let flusher = store.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        loop {
            tick.tick().await;
            let s = flusher.clone();
            let _ = tokio::task::spawn_blocking(move || s.flush_idle(Duration::from_millis(500))).await;
        }
    });

    let maintainer = store.clone();
    let every = Duration::from_secs(args.maintain_secs.max(1));
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let s = maintainer.clone();
            let _ = tokio::task::spawn_blocking(move || s.maintain()).await;
        }
    });

    if let Some(addr) = &args.mqttsn_listen {
        let sock = tokio::net::UdpSocket::bind(addr).await.with_context(|| format!("binding udp {addr}"))?;
        let s = store.clone();
        tokio::spawn(async move {
            if let Err(e) = edge_store::mqttsn::serve(sock, s).await {
                tracing::error!("MQTT-SN endpoint stopped: {e}");
            }
        });
    }

    if let Some(addr) = args.mqttsn_dtls_listen.clone() {
        let s = store.clone();
        tokio::spawn(async move {
            if let Err(e) = edge_store::mqttsn::serve_dtls(&addr, s).await {
                tracing::error!("MQTT-SN over DTLS endpoint stopped: {e:#}");
            }
        });
    }

    let listener = tokio::net::TcpListener::bind(&args.listen).await?;
    match (&args.tls_cert, &args.tls_key) {
        (Some(cert), Some(key)) => {
            let tls = edge_store::tls::TlsListener::new(listener, edge_store::tls::server_config(cert, key)?)?;
            tracing::info!("edge-store listening on https://{}", axum::serve::Listener::local_addr(&tls)?);
            axum::serve(tls, router(store)).await?;
        }
        _ => {
            tracing::info!("edge-store listening on http://{}", listener.local_addr()?);
            axum::serve(listener, router(store)).await?;
        }
    }
    Ok(())
}
