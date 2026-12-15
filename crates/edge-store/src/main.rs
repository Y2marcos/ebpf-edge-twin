use anyhow::Context;
use clap::Parser;
use edge_store::{router, PartitionConfig, Store};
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
    };
    let store = Arc::new(Store::open(args.data.clone(), cfg)?);

    let flusher = store.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        loop {
            tick.tick().await;
            let s = flusher.clone();
            let _ = tokio::task::spawn_blocking(move || s.flush_idle(Duration::from_millis(500))).await;
        }
    });

    let listener = tokio::net::TcpListener::bind(&args.listen).await?;
    tracing::info!("edge-store listening on http://{}", listener.local_addr()?);
    axum::serve(listener, router(store)).await?;
    Ok(())
}
