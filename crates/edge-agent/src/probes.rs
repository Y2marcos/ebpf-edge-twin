//! Loading and attaching the eBPF probes, and the async ring-buffer drain.

use crate::btf;
use crate::config::{Config, PolicyConfig, PolicyMapEntry};
use crate::pipeline::{KernelStats, Pipeline};
use anyhow::Context;
use aya::maps::{Array, HashMap as BpfHashMap, MapData, RingBuf};
use aya::programs::{tc, BtfTracePoint, RawTracePoint, SchedClassifier, TcAttachType};
use aya::{Ebpf, EbpfLoader};
use edge_common::{stat, CommKey, SkbLayout, SyscallPolicy, TelemetryEvent};
use std::ffi::CString;
use std::net::IpAddr;
use std::time::Duration;
use tokio::io::unix::AsyncFd;

pub struct Probes {
    /// Keeps programs, links and the remaining maps alive; rules are updated
    /// in its maps while it runs.
    ebpf: Ebpf,
    ring: AsyncFd<RingBuf<MapData>>,
    stats: Array<MapData, u64>,
}

fn raise_memlock() {
    // Kernels before 5.11 account BPF memory against RLIMIT_MEMLOCK.
    let lim = libc::rlimit { rlim_cur: libc::RLIM_INFINITY, rlim_max: libc::RLIM_INFINITY };
    // SAFETY: plain syscall with a valid pointer.
    if unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &lim) } != 0 {
        tracing::debug!("could not raise RLIMIT_MEMLOCK (fine on kernels >= 5.11)");
    }
}

impl Probes {
    pub fn load(cfg: &Config) -> anyhow::Result<Self> {
        raise_memlock();
        let pc = &cfg.probes;
        let mut ebpf = EbpfLoader::new()
            .map_max_entries("EVENTS", pc.ringbuf_bytes)
            .load_file(&pc.path)
            .with_context(|| format!("loading {}", pc.path.display()))?;

        // 1. Fill maps before any program is attached.
        let kbtf = btf::Btf::from_sys_fs().context("reading /sys/kernel/btf/vmlinux (CONFIG_DEBUG_INFO_BTF=y)")?;
        if pc.track_drops {
            let layout = btf::skb_layout(&kbtf).context("resolving sk_buff layout from BTF")?;
            tracing::info!(?layout, "sk_buff layout resolved from kernel BTF");
            let mut m: Array<_, SkbLayout> = Array::try_from(ebpf.map_mut("SKB_LAYOUT").context("SKB_LAYOUT map")?)?;
            m.set(0, &layout, 0)?;
        }
        write_rules(&mut ebpf, &cfg.policies, &cfg.connect_allow)?;
        for p in &cfg.policies {
            tracing::info!(comm = %p.comm, "syscall policy loaded");
        }

        // 2. Attach.
        if !pc.can_interfaces.is_empty() {
            for (name, dir) in [("can_ingress", TcAttachType::Ingress), ("can_egress", TcAttachType::Egress)] {
                if dir == TcAttachType::Egress && !pc.can_egress {
                    continue;
                }
                let prog: &mut SchedClassifier = ebpf.program_mut(name).context(name)?.try_into()?;
                prog.load()?;
                for iface in &pc.can_interfaces {
                    let c = CString::new(iface.as_str())?;
                    // clsact is only needed for the netlink path (< 6.6); EEXIST is fine.
                    let _ = tc::qdisc_add_clsact(c.as_c_str());
                    prog.attach(c.as_c_str(), dir).with_context(|| format!("attaching {name} to {iface}"))?;
                    tracing::info!(%iface, ?dir, "CAN classifier attached");
                }
            }
        }
        if pc.track_drops {
            let abtf = aya::Btf::from_sys_fs()?;
            let prog: &mut BtfTracePoint = ebpf.program_mut("kfree_skb").context("kfree_skb")?.try_into()?;
            prog.load("kfree_skb", &abtf)?;
            prog.attach()?;
            tracing::info!("kfree_skb drop tracer attached");
        }
        if pc.audit_syscalls && !cfg.policies.is_empty() {
            let prog: &mut RawTracePoint = ebpf.program_mut("sys_enter").context("sys_enter")?.try_into()?;
            prog.load()?;
            prog.attach("sys_enter")?;
            tracing::info!("sys_enter auditor attached");
        }

        let ring = RingBuf::try_from(ebpf.take_map("EVENTS").context("EVENTS map")?)?;
        let stats = Array::try_from(ebpf.take_map("STATS").context("STATS map")?)?;
        // SAFETY: the ring buffer owns its map fd, which stays open and unchanged
        // until the AsyncFd (and with it the RingBuf) is dropped.
        let ring = unsafe { AsyncFd::register(ring) }.map_err(std::io::Error::from)?;
        Ok(Self { ebpf, ring, stats })
    }

    /// Drain what is in the ring buffer now (before switching probes).
    pub fn drain_now(&mut self, pipeline: &mut Pipeline) -> std::io::Result<()> {
        drain(self.ring.get_mut(), pipeline)
    }

    /// Replace the syscall policies and the connect allowlist of the running
    /// probes (no reload, no gap in auditing).
    pub fn apply_rules(&mut self, policies: &[PolicyConfig], connect_allow: &[IpAddr]) -> anyhow::Result<()> {
        write_rules(&mut self.ebpf, policies, connect_allow)
    }

    pub fn kernel_stats(&self) -> anyhow::Result<KernelStats> {
        Ok(KernelStats {
            reserve_failed: self.stats.get(&stat::RINGBUF_RESERVE_FAILED, 0)?,
            avail_bytes: self.stats.get(&stat::RINGBUF_AVAIL_BYTES, 0)?,
            ring_bytes: self.stats.get(&stat::RINGBUF_SIZE_BYTES, 0)?,
            submitted: self.stats.get(&stat::EVENTS_SUBMITTED, 0)?,
        })
    }

    /// Drain the ring buffer forever. The task sleeps in epoll until the kernel
    /// signals new records, so an idle bus costs no CPU.
    /// Cancel-safe: dropping the future between wakeups loses nothing.
    pub async fn run(&mut self, pipeline: &mut Pipeline, stats_every: Duration) -> anyhow::Result<()> {
        let mut tick = tokio::time::interval(stats_every.min(Duration::from_millis(20)));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_stats = std::time::Instant::now();
        loop {
            tokio::select! {
                guard = self.ring.readable_mut() => {
                    let mut guard = guard?;
                    drain(guard.get_inner_mut(), pipeline)?;
                    guard.clear_ready();
                }
                // Most CAN frames are submitted without a wakeup: drain on the tick.
                _ = tick.tick() => drain(self.ring.get_mut(), pipeline)?,
            }
            if last_stats.elapsed() >= stats_every {
                last_stats = std::time::Instant::now();
                pipeline.set_kernel_stats(self.kernel_stats()?);
            }
            pipeline.tick()?;
        }
    }
}

/// Make the POLICY and CONNECT_ALLOW maps hold exactly these rules. Every
/// rule is resolved first, so a bad one changes nothing; new entries are
/// written before stale ones are removed, so no service goes unaudited.
fn write_rules(ebpf: &mut Ebpf, policies: &[PolicyConfig], connect_allow: &[IpAddr]) -> anyhow::Result<()> {
    let entries: Vec<(CommKey, SyscallPolicy)> = policies.iter().map(|p| p.to_map_entry()).collect::<Result<_, _>>()?;
    // IPv4-mapped IPv6 destinations are checked against the IPv4 list.
    let v4: Vec<u32> = connect_allow
        .iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(a) => Some(*a),
            IpAddr::V6(a) => a.to_ipv4_mapped(),
        })
        .map(|a| u32::from_ne_bytes(a.octets()))
        .collect();
    let v6: Vec<[u8; 16]> = connect_allow
        .iter()
        .filter_map(|ip| match ip {
            IpAddr::V6(a) => Some(a.octets()),
            _ => None,
        })
        .collect();
    {
        let mut m: BpfHashMap<_, CommKey, SyscallPolicy> =
            BpfHashMap::try_from(ebpf.map_mut("POLICY").context("POLICY map")?)?;
        let stale: Vec<CommKey> =
            m.keys().filter_map(Result::ok).filter(|k| !entries.iter().any(|(e, _)| e.comm == k.comm)).collect();
        for (k, v) in &entries {
            m.insert(k, v, 0)?;
        }
        for k in stale {
            m.remove(&k)?;
        }
    }
    {
        let mut m: BpfHashMap<_, u32, u8> = BpfHashMap::try_from(ebpf.map_mut("CONNECT_ALLOW").context("CONNECT_ALLOW map")?)?;
        let stale: Vec<u32> = m.keys().filter_map(Result::ok).filter(|k| !v4.contains(k)).collect();
        for a in &v4 {
            m.insert(a, &1u8, 0)?;
        }
        for k in stale {
            m.remove(&k)?;
        }
    }
    {
        let mut m: BpfHashMap<_, [u8; 16], u8> =
            BpfHashMap::try_from(ebpf.map_mut("CONNECT_ALLOW6").context("CONNECT_ALLOW6 map")?)?;
        let stale: Vec<[u8; 16]> = m.keys().filter_map(Result::ok).filter(|k| !v6.contains(k)).collect();
        for a in &v6 {
            m.insert(a, &1u8, 0)?;
        }
        for k in stale {
            m.remove(&k)?;
        }
    }
    Ok(())
}

fn drain(ring: &mut RingBuf<MapData>, pipeline: &mut Pipeline) -> std::io::Result<()> {
    while let Some(item) = ring.next() {
        match TelemetryEvent::from_ne_bytes(&item) {
            Some(ev) => pipeline.push(ev)?,
            None => tracing::warn!(len = item.len(), "short ring buffer record"),
        }
    }
    Ok(())
}
