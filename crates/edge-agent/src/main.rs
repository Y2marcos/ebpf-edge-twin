use anyhow::Context;
use clap::Parser;
use edge_agent::config::Config;
use edge_agent::pipeline::Pipeline;
use edge_agent::shed::Shedder;
use edge_agent::uplink::{self, UplinkStats};
use edge_agent::wal::Wal;
use edge_agent::{clock, sim};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;

/// eBPF edge gateway agent.
#[derive(Parser)]
struct Args {
    /// TOML configuration (see deploy/agent.toml).
    #[arg(long, short)]
    config: Option<PathBuf>,
    /// Override `store_url`.
    #[arg(long)]
    store_url: Option<String>,
    /// Override `wal.dir`.
    #[arg(long)]
    wal_dir: Option<PathBuf>,
    /// Override `gateway_id` (hex).
    #[arg(long)]
    gateway_id: Option<String>,
    /// Override `probes.path`.
    #[arg(long)]
    probes: Option<PathBuf>,
    /// Override `probes.can_interfaces` (comma separated, empty string = none).
    #[arg(long)]
    can: Option<String>,
    /// Generate synthetic CAN/drop/alert traffic instead of loading probes.
    #[arg(long)]
    simulate: bool,
    /// Simulated CAN frames per second.
    #[arg(long, default_value_t = 2_000)]
    sim_rate: u64,
    /// Spread a scripted incident over this many seconds (0 = no incident).
    #[arg(long, default_value_t = 60)]
    sim_incident_secs: u64,
    /// Seed of the simulated traffic (different gateways, different values).
    #[arg(long, default_value_t = 0x5EED)]
    sim_seed: u64,
    /// Simulate a kernel ring buffer this full (percent): above 75% the agent
    /// sheds load, at 95% and up some events are lost in the kernel.
    #[arg(long, default_value_t = 0)]
    sim_ring_fill: u64,
    /// Stop after this many seconds (default: run until Ctrl-C).
    #[arg(long)]
    run_for: Option<u64>,
    /// Print this kernel's `enum skb_drop_reason` (from BTF) and exit. Drop
    /// events carry the numeric reason; the numbering differs between kernels.
    #[arg(long)]
    list_drop_reasons: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let args = Args::parse();
    if args.list_drop_reasons {
        let btf = edge_agent::btf::Btf::from_sys_fs().context("reading /sys/kernel/btf/vmlinux")?;
        for (name, v) in btf.enum_values("skb_drop_reason").context("kernel has no enum skb_drop_reason (< 5.17)")? {
            println!("{v:>4}  {}", name.trim_start_matches("SKB_DROP_REASON_"));
        }
        return Ok(());
    }
    let mut cfg = match &args.config {
        Some(p) => Config::load(p)?,
        None => Config::default(),
    };
    if let Some(u) = args.store_url {
        cfg.store_url = u;
    }
    if let Some(d) = args.wal_dir {
        cfg.wal.dir = d;
    }
    if let Some(g) = args.gateway_id {
        cfg.gateway_id = g;
    }
    if let Some(p) = args.probes {
        cfg.probes.path = p;
    }
    if let Some(c) = args.can {
        cfg.probes.can_interfaces = c.split(',').filter(|s| !s.is_empty()).map(str::to_string).collect();
    }
    let gateway_id = cfg.gateway_id()?;
    let token = cfg.uplink.token()?;
    if token.is_none() {
        tracing::warn!("no uplink token configured: batches are not signed");
    }
    if cfg.store_url.starts_with("mqttsn://") {
        // One batch per datagram: size batches to fit, and send the stats
        // marker on change or every 250 ms instead of in every small batch.
        let room = cfg.uplink.mqttsn_max_datagram.min(edge_common::mqttsn::MAX_PACKET)
            - edge_common::mqttsn::PUBLISH_OVERHEAD
            - edge_common::wire::BATCH_HEADER_LEN
            - 4
            - edge_common::wire::MAC_LEN;
        let fit = (room / edge_common::EVENT_SIZE).saturating_sub(1).max(1);
        if cfg.batch.max_events > fit {
            tracing::info!(
                max_events = fit,
                datagram = cfg.uplink.mqttsn_max_datagram,
                "batch size fitted to MQTT-SN datagrams"
            );
            cfg.batch.max_events = fit;
        }
        cfg.batch.marker_every_ms.get_or_insert(250);
    }

    let wal = Wal::open(cfg.wal.clone()).with_context(|| format!("opening WAL in {}", cfg.wal.dir.display()))?;
    let epoch = wal.next_epoch()?;
    tracing::info!(
        gateway = format!("{gateway_id:016x}"),
        epoch,
        pending_batches = wal.pending().len(),
        "agent starting"
    );
    let wal = Arc::new(Mutex::new(wal));
    let notify = Arc::new(Notify::new());
    let ustats = Arc::new(UplinkStats::default());
    tokio::spawn(uplink::run(uplink::Uplink {
        url: cfg.store_url.clone(),
        gateway_id,
        settings: cfg.uplink.clone(),
        token,
        wal: wal.clone(),
        notify: notify.clone(),
        stats: ustats.clone(),
    }));

    let mut pipeline = Pipeline::new(
        gateway_id,
        epoch,
        cfg.batch.clone(),
        Shedder::new(cfg.shedding.clone()),
        wal.clone(),
        notify.clone(),
    );

    let stop = async {
        match args.run_for {
            Some(s) => tokio::time::sleep(Duration::from_secs(s)).await,
            None => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    };

    let started = clock::monotonic_ns();
    let report = {
        let wal = wal.clone();
        let ustats = ustats.clone();
        async move {
            let mut t = tokio::time::interval(Duration::from_secs(10));
            t.tick().await;
            loop {
                t.tick().await;
                let w = wal.lock().unwrap();
                tracing::info!(
                    uptime_s = (clock::monotonic_ns() - started) / 1_000_000_000,
                    wal_pending_batches = w.pending().len(),
                    wal_dropped_events = w.dropped_events,
                    uplink = if ustats.connected.load(Ordering::Relaxed) { "up" } else { "down" },
                    acked = ustats.acked.load(Ordering::Relaxed),
                    "status"
                );
            }
        }
    };

    let result = if args.simulate {
        let sc = sim::SimConfig {
            can_rate_hz: args.sim_rate,
            incident_span_s: args.sim_incident_secs,
            seed: args.sim_seed,
            ring_fill_pct: args.sim_ring_fill,
        };
        tokio::select! {
            r = sim::run(sc, &mut pipeline) => r,
            _ = stop => Ok(()),
            _ = report => Ok(()),
        }
    } else {
        run_probes(&cfg, &mut pipeline, stop, report).await
    };
    if let Err(e) = &result {
        tracing::error!("{e:#}");
    }

    // Seal what we have and give the uplink a moment to drain.
    pipeline.flush()?;
    wal.lock().unwrap().flush()?;
    notify.notify_one();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !wal.lock().unwrap().pending().is_empty() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let w = wal.lock().unwrap();
    tracing::info!(
        events_in = pipeline.events_in,
        shed = pipeline.shedder.shed,
        batches = pipeline.batches_out,
        unsent_batches = w.pending().len(),
        "agent stopped"
    );
    result
}

#[cfg(feature = "ebpf")]
async fn run_probes(
    cfg: &Config,
    pipeline: &mut Pipeline,
    stop: impl std::future::Future<Output = ()>,
    report: impl std::future::Future<Output = ()>,
) -> anyhow::Result<()> {
    let probes = edge_agent::probes::Probes::load(cfg)?;
    let every = Duration::from_millis(cfg.probes.stats_interval_ms);
    tokio::select! {
        r = probes.run(pipeline, every) => r,
        _ = stop => Ok(()),
        _ = report => Ok(()),
    }
}

#[cfg(not(feature = "ebpf"))]
async fn run_probes(
    _: &Config,
    _: &mut Pipeline,
    _: impl std::future::Future<Output = ()>,
    _: impl std::future::Future<Output = ()>,
) -> anyhow::Result<()> {
    anyhow::bail!("built without the `ebpf` feature: use --simulate")
}
