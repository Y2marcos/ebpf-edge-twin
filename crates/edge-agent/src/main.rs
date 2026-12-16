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
use tokio::sync::{mpsc, Notify};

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
    // Rules and probes applied over the air replace agent.toml's.
    let base_cfg = cfg.clone();
    if cfg.ota.enabled() {
        let st = edge_agent::ota::OtaStateFile::load(&cfg.ota.dir)?;
        if st.version > 0 {
            tracing::info!(version = st.version, "running rules and probes from an OTA bundle");
        }
        st.overlay(&mut cfg);
    }
    let gateway_id = cfg.gateway_id()?;
    let token = cfg.uplink.token()?;
    if token.is_none() {
        tracing::warn!("no uplink token configured: batches are not signed");
    }
    let dtls = cfg.store_url.starts_with("mqttsn+dtls://");
    if dtls && token.is_none() {
        anyhow::bail!("mqttsn+dtls:// needs an uplink token: the DTLS key is derived from it");
    }
    if cfg.store_url.starts_with("mqttsn://") || dtls {
        // One batch per datagram: size batches to fit, and send the stats
        // marker on change or every 250 ms instead of in every small batch.
        let room = cfg.uplink.mqttsn_max_datagram.min(edge_common::mqttsn::MAX_PACKET)
            - edge_common::mqttsn::PUBLISH_OVERHEAD
            - if dtls { edge_common::mqttsn::DTLS_OVERHEAD } else { 0 }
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
        token: token.clone(),
        wal: wal.clone(),
        notify: notify.clone(),
        stats: ustats.clone(),
    }));

    let (ota_tx, mut ota_rx) = mpsc::channel::<edge_agent::ota::Update>(1);
    if cfg.ota.enabled() {
        let client = edge_agent::ota::OtaClient::new(
            cfg.ota.clone(),
            &cfg.store_url,
            gateway_id,
            token.clone(),
            cfg.uplink.ca_file.as_deref(),
            ota_tx,
        )?;
        tokio::spawn(client.run());
    } else {
        drop(ota_tx);
    }

    let mut pipeline = Pipeline::new(
        gateway_id,
        epoch,
        cfg.batch.clone(),
        Shedder::new(cfg.shedding.clone()),
        wal.clone(),
        notify.clone(),
    );

    // Stop on Ctrl-C, SIGTERM (systemd) or after --run-for; then seal the
    // last batch and give the uplink a moment to deliver what is pending.
    let stop = async {
        let run_for = async {
            match args.run_for {
                Some(s) => tokio::time::sleep(Duration::from_secs(s)).await,
                None => std::future::pending().await,
            }
        };
        let term = async {
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(mut s) => {
                    s.recv().await;
                }
                Err(_) => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = run_for => {}
            _ = tokio::signal::ctrl_c() => tracing::info!("interrupted, stopping"),
            _ = term => tracing::info!("terminated, stopping"),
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

    tokio::pin!(stop);
    tokio::pin!(report);
    let result = if args.simulate {
        let mut sim = sim::Sim::new(sim::SimConfig {
            can_rate_hz: args.sim_rate,
            incident_span_s: args.sim_incident_secs,
            seed: args.sim_seed,
            ring_fill_pct: args.sim_ring_fill,
        });
        loop {
            tokio::select! {
                r = sim.run(&mut pipeline) => break r,
                Some(u) = ota_rx.recv() => {
                    let out = apply_simulated(&u, &mut pipeline);
                    let _ = u.reply.send(out);
                }
                _ = &mut stop => break Ok(()),
                _ = &mut report => break Ok(()),
            }
        }
    } else {
        run_probes(&cfg, &base_cfg, &mut pipeline, stop, report, &mut ota_rx).await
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

/// OTA in `--simulate` mode: rules are checked and the shedding part takes
/// effect; a probe object is checked and "loaded" by starting a new epoch.
fn apply_simulated(u: &edge_agent::ota::Update, pipeline: &mut Pipeline) -> edge_agent::ota::Outcome {
    use edge_agent::config::PolicyMapEntry;
    use edge_agent::ota::Outcome;
    let mut detail = Vec::new();
    if let Some(r) = &u.rules {
        if let Err(e) = r.policies.iter().try_for_each(|p| p.to_map_entry().map(drop)) {
            return Outcome::Failed(format!("rules: {e:#}"));
        }
        pipeline.shedder.set_critical(r.critical_can_ids.iter().copied());
        detail.push(rules_summary(r));
    }
    let mut epoch = None;
    if let Some(p) = &u.probes {
        if let Err(e) = std::fs::read(p).map_err(anyhow::Error::from).and_then(|b| edge_agent::ota::check_bpf_object(&b)) {
            return Outcome::Failed(format!("probes: {e:#}"));
        }
        match pipeline.new_epoch() {
            Ok(e) => epoch = Some(e),
            Err(e) => return Outcome::Failed(format!("starting a new epoch: {e}")),
        }
        detail.push(format!("probes switched (simulated), epoch {}", pipeline.epoch()));
    }
    Outcome::Applied { epoch, detail: detail.join("; ") }
}

fn rules_summary(r: &edge_common::ota::RulesBundle) -> String {
    format!(
        "rules: {} policies, {} connect destinations, {} critical CAN ids",
        r.policies.len(),
        r.connect_allow.len(),
        r.critical_can_ids.len()
    )
}

#[cfg(feature = "ebpf")]
async fn run_probes(
    cfg: &Config,
    base_cfg: &Config,
    pipeline: &mut Pipeline,
    mut stop: std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
    mut report: std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
    ota_rx: &mut mpsc::Receiver<edge_agent::ota::Update>,
) -> anyhow::Result<()> {
    use edge_agent::ota::Outcome;
    use edge_agent::probes::Probes;
    use tokio::time::Instant;

    /// New probes on probation.
    struct Pending {
        deadline: Instant,
        flowing: bool,
        events_at: u64,
        epoch: u32,
        prev: Config,
        detail: String,
        reply: tokio::sync::oneshot::Sender<Outcome>,
    }

    let mut active = cfg.clone();
    let mut probes = match Probes::load(&active) {
        Ok(p) => p,
        Err(e) if active.probes.path != base_cfg.probes.path => {
            tracing::error!("probes from the OTA bundle failed to load ({e:#}); using {}", base_cfg.probes.path.display());
            active.probes.path = base_cfg.probes.path.clone();
            Probes::load(&active)?
        }
        Err(e) => return Err(e),
    };
    let every = Duration::from_millis(cfg.probes.stats_interval_ms);
    let health = Duration::from_secs(cfg.ota.health_secs.max(1));
    let mut pending: Option<Pending> = None;
    loop {
        let deadline = pending.as_ref().map(|p| p.deadline);
        tokio::select! {
            r = probes.run(pipeline, every) => return r,
            _ = &mut stop => return Ok(()),
            _ = &mut report => return Ok(()),
            Some(u) = ota_rx.recv(), if pending.is_none() => {
                let mut next = active.clone();
                let mut detail = Vec::new();
                if let Some(r) = &u.rules {
                    edge_agent::ota::apply_rules_to_config(r, &mut next);
                    detail.push(rules_summary(r));
                }
                match &u.probes {
                    None => match probes.apply_rules(&next.policies, &next.connect_allow) {
                        Ok(()) => {
                            pipeline.shedder.set_critical(next.shedding.critical_can_ids.iter().copied());
                            active = next;
                            let _ = u.reply.send(Outcome::Applied { epoch: None, detail: detail.join("; ") });
                        }
                        Err(e) => {
                            let _ = u.reply.send(Outcome::Failed(format!("rules: {e:#}")));
                        }
                    },
                    Some(path) => {
                        next.probes.path = path.clone();
                        match Probes::load(&next) {
                            Err(e) => {
                                let _ = u.reply.send(Outcome::Failed(format!("loading the new probes: {e:#}")));
                            }
                            Ok(new) => {
                                // Make before break: the new probes are attached
                                // already; drain the old ring, then detach it.
                                let flowing = pipeline.last_event_at.is_some_and(|t| t.elapsed() < Duration::from_secs(10));
                                probes.drain_now(pipeline)?;
                                drop(std::mem::replace(&mut probes, new));
                                let epoch = pipeline.new_epoch()?;
                                pipeline.shedder.set_critical(next.shedding.critical_can_ids.iter().copied());
                                tracing::info!(version = u.version, epoch, "switched to new probes; checking they deliver events");
                                detail.push(format!("probes switched, epoch {epoch}"));
                                let prev = std::mem::replace(&mut active, next);
                                pending = Some(Pending {
                                    deadline: Instant::now() + health,
                                    flowing,
                                    events_at: pipeline.events_in,
                                    epoch,
                                    prev,
                                    detail: detail.join("; "),
                                    reply: u.reply,
                                });
                            }
                        }
                    }
                }
            }
            _ = tokio::time::sleep_until(deadline.unwrap_or_else(Instant::now)), if deadline.is_some() => {
                let p = pending.take().unwrap();
                if !p.flowing || pipeline.events_in > p.events_at {
                    let _ = p.reply.send(Outcome::Applied { epoch: Some(p.epoch), detail: p.detail });
                    continue;
                }
                let why = format!("the new probes delivered no events in {} s", health.as_secs());
                match Probes::load(&p.prev) {
                    Ok(old) => {
                        probes.drain_now(pipeline)?;
                        drop(std::mem::replace(&mut probes, old));
                        let epoch = pipeline.new_epoch()?;
                        pipeline.shedder.set_critical(p.prev.shedding.critical_can_ids.iter().copied());
                        active = p.prev;
                        tracing::warn!(epoch, "{why}: previous probes restored");
                        let _ = p.reply.send(Outcome::RolledBack(format!("{why}; previous probes restored (epoch {epoch})")));
                    }
                    Err(e) => {
                        let _ = p.reply.send(Outcome::RolledBack(format!("{why}, and the previous probes failed to load ({e:#}); keeping the new ones")));
                    }
                }
            }
        }
    }
}

#[cfg(not(feature = "ebpf"))]
async fn run_probes(
    _: &Config,
    _: &Config,
    _: &mut Pipeline,
    _: std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
    _: std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
    _: &mut mpsc::Receiver<edge_agent::ota::Update>,
) -> anyhow::Result<()> {
    anyhow::bail!("built without the `ebpf` feature: use --simulate")
}
