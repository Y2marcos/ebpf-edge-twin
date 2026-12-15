//! Agent configuration (TOML). See `deploy/agent.toml` for a commented example.

use crate::shed::ShedConfig;
use crate::wal::WalConfig;
use anyhow::{bail, Context};
use edge_common::{policy_flags, CommKey, SyscallPolicy, ANY_UID};
use serde::Deserialize;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Hex gateway id. Empty = derived from /etc/machine-id.
    pub gateway_id: String,
    /// WebSocket ingest endpoint of the event store.
    pub store_url: String,
    pub probes: ProbeConfig,
    pub batch: BatchConfig,
    pub shedding: ShedConfig,
    pub wal: WalConfig,
    /// Services whose syscalls are audited.
    pub policies: Vec<PolicyConfig>,
    /// IPv4 and IPv6 destinations audited services may `connect()` to.
    pub connect_allow: Vec<IpAddr>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            gateway_id: String::new(),
            store_url: "ws://127.0.0.1:7070/ingest".into(),
            probes: ProbeConfig::default(),
            batch: BatchConfig::default(),
            shedding: ShedConfig::default(),
            wal: WalConfig::default(),
            policies: Vec::new(),
            connect_allow: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProbeConfig {
    /// Compiled eBPF object (probes/target/bpfel-unknown-none/release/edge-probes).
    pub path: PathBuf,
    /// Interfaces to attach the CAN TC classifier to (can0, vcan0, ...).
    pub can_interfaces: Vec<String>,
    /// Also capture frames the gateway transmits.
    pub can_egress: bool,
    pub track_drops: bool,
    pub audit_syscalls: bool,
    /// Ring buffer size in bytes (power of two, multiple of the page size).
    pub ringbuf_bytes: u32,
    /// How often to sample kernel counters (fill depth, losses).
    pub stats_interval_ms: u64,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            path: PathBuf::from("/usr/lib/edge-agent/edge-probes"),
            can_interfaces: vec!["can0".into()],
            can_egress: false,
            track_drops: true,
            audit_syscalls: true,
            ringbuf_bytes: 1 << 20,
            stats_interval_ms: 100,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BatchConfig {
    pub max_events: usize,
    /// Upper bound on how long an event waits at the edge before it is
    /// written to the WAL and offered to the uplink.
    pub max_latency_ms: u64,
}

impl Default for BatchConfig {
    fn default() -> Self {
        Self { max_events: 512, max_latency_ms: 20 }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    /// Task comm (first 15 bytes of the executable name).
    pub comm: String,
    /// Expected UID; any UID if omitted.
    pub uid: Option<u32>,
    /// Allowed syscalls, by name ("read") or number. Names use the agent's
    /// own architecture, which is the gateway's.
    pub syscalls: Vec<SyscallRef>,
    /// Check `connect()` destinations against `connect_allow`.
    #[serde(default)]
    pub check_connect: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum SyscallRef {
    Nr(u32),
    Name(String),
}

impl PolicyConfig {
    pub fn to_map_entry(&self) -> anyhow::Result<(CommKey, SyscallPolicy)> {
        if self.comm.is_empty() || self.comm.len() > 15 {
            bail!("policy comm '{}' must be 1..=15 bytes", self.comm);
        }
        let mut p = SyscallPolicy::empty(self.uid.unwrap_or(ANY_UID));
        for s in &self.syscalls {
            let nr = match s {
                SyscallRef::Nr(n) => *n,
                SyscallRef::Name(name) => syscalls::Sysno::from_str(name)
                    .map_err(|_| anyhow::anyhow!("unknown syscall '{name}' on this architecture"))?
                    .id() as u32,
            };
            p.allow(nr);
        }
        if self.check_connect {
            p.flags |= policy_flags::CHECK_CONNECT;
        }
        Ok((CommKey::new(&self.comm), p))
    }
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
    }

    pub fn gateway_id(&self) -> anyhow::Result<u64> {
        if !self.gateway_id.is_empty() {
            let s = self.gateway_id.trim_start_matches("0x");
            return u64::from_str_radix(s, 16).with_context(|| format!("gateway_id '{}' is not hex", self.gateway_id));
        }
        let mid = std::fs::read_to_string("/etc/machine-id").context("no gateway_id and no /etc/machine-id")?;
        // FNV-1a of the machine id: stable across reboots and reinstalls of the agent.
        Ok(mid.trim().bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ b as u64).wrapping_mul(0x0100_0000_01b3)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_config_parses() {
        let cfg: Config = toml::from_str(include_str!("../../../deploy/agent.toml")).unwrap();
        assert_eq!(cfg.gateway_id().unwrap(), 0x00C0_FFEE_0000_0001);
        assert_eq!(cfg.probes.can_interfaces, ["can0"]);
        let (key, pol) = cfg.policies[0].to_map_entry().unwrap();
        assert_eq!(&key.comm[..10], b"can-bridge");
        let read = syscalls::Sysno::read.id() as u32;
        let execve = syscalls::Sysno::execve.id() as u32;
        assert!(pol.allows(read) && !pol.allows(execve));
        assert_eq!(pol.flags & policy_flags::CHECK_CONNECT, policy_flags::CHECK_CONNECT);
    }

    #[test]
    fn bad_policies_are_rejected() {
        let p = PolicyConfig { comm: "x".into(), uid: None, syscalls: vec![SyscallRef::Name("nope".into())], check_connect: false };
        assert!(p.to_map_entry().is_err());
        let p = PolicyConfig { comm: "way-too-long-comm".into(), uid: None, syscalls: vec![], check_connect: false };
        assert!(p.to_map_entry().is_err());
    }
}
