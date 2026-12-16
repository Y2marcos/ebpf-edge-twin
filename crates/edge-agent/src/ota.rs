//! Over-the-air updates of probes and rules (agent side).
//!
//! The OTA task polls the store for the newest signed bundle for this
//! gateway, verifies it against the pinned Ed25519 key, downloads and checks
//! the probe object for this architecture, and hands an [`Update`] to the
//! task that owns the probes. That task applies rules to the live BPF maps,
//! or loads the new probes next to the running ones, switches over (a new
//! epoch) and rolls back if they stop delivering events. Applied bundles are
//! recorded in `<dir>/state.json`, so they survive a restart. Every attempt
//! is reported to the store, signed with the gateway's uplink token.

use crate::config::Config;
use anyhow::{anyhow, bail, Context};
use edge_common::ota::{self, Manifest, OtaReport, OtaState, RulesBundle, SignedManifest};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OtaConfig {
    /// Ed25519 public key of the bundle signer, hex (`edge-ota keygen`).
    /// Without a key, OTA is off.
    pub public_key: Option<String>,
    /// Read the public key from this file instead.
    pub public_key_file: Option<PathBuf>,
    /// Store base URL (http:// or https://). Default: derived from a ws://
    /// or wss:// `store_url`; required with MQTT-SN.
    pub url: Option<String>,
    /// How often to ask the store for a newer bundle.
    pub poll_secs: u64,
    /// Applied bundles and downloaded probe objects.
    pub dir: PathBuf,
    /// After switching probes, they must deliver events within this many
    /// seconds (if events were flowing before), or the old ones come back.
    pub health_secs: u64,
}

impl Default for OtaConfig {
    fn default() -> Self {
        Self {
            public_key: None,
            public_key_file: None,
            url: None,
            poll_secs: 60,
            dir: PathBuf::from("/var/lib/edge-agent/ota"),
            health_secs: 15,
        }
    }
}

impl OtaConfig {
    pub fn enabled(&self) -> bool {
        self.public_key.is_some() || self.public_key_file.is_some()
    }

    pub fn key(&self) -> anyhow::Result<[u8; 32]> {
        let text = match (&self.public_key, &self.public_key_file) {
            (Some(k), _) => k.clone(),
            (None, Some(f)) => std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?,
            (None, None) => bail!("no OTA public key"),
        };
        Ok(ota::parse_key(&text)?)
    }

    /// HTTP base URL of the store.
    pub fn base_url(&self, store_url: &str) -> anyhow::Result<String> {
        if let Some(u) = &self.url {
            return Ok(u.trim_end_matches('/').to_string());
        }
        let (scheme, rest) = store_url.split_once("://").ok_or_else(|| anyhow!("bad store_url"))?;
        let scheme = match scheme {
            "ws" => "http",
            "wss" => "https",
            _ => bail!("set [ota] url: it cannot be derived from a {scheme}:// store_url"),
        };
        let authority = rest.split('/').next().unwrap_or(rest);
        Ok(format!("{scheme}://{authority}"))
    }
}

/// What the agent runs now, persisted across restarts.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct OtaStateFile {
    /// Highest bundle version applied (0 = only agent.toml).
    pub version: u64,
    /// Rules from the last bundle that had rules; they replace agent.toml's.
    pub rules: Option<RulesBundle>,
    /// Probe object from the last bundle that had one for this architecture.
    pub probes: Option<PathBuf>,
}

impl OtaStateFile {
    pub fn load(dir: &Path) -> anyhow::Result<Self> {
        match std::fs::read(dir.join("state.json")) {
            Ok(b) => Ok(serde_json::from_slice(&b).context("parsing OTA state.json")?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }

    pub fn save(&self, dir: &Path) -> anyhow::Result<()> {
        std::fs::create_dir_all(dir)?;
        let tmp = dir.join("state.json.tmp");
        let f = std::fs::File::create(&tmp)?;
        serde_json::to_writer_pretty(&f, self)?;
        f.sync_all()?;
        std::fs::rename(tmp, dir.join("state.json"))?;
        Ok(())
    }

    /// Put the applied rules and probes into `cfg` (at startup).
    pub fn overlay(&self, cfg: &mut Config) {
        if let Some(r) = &self.rules {
            apply_rules_to_config(r, cfg);
        }
        if let Some(p) = self.probes.as_ref().filter(|p| p.exists()) {
            cfg.probes.path = p.clone();
        }
    }
}

pub fn apply_rules_to_config(r: &RulesBundle, cfg: &mut Config) {
    cfg.policies = r.policies.clone();
    cfg.connect_allow = r.connect_allow.clone();
    cfg.shedding.critical_can_ids = r.critical_can_ids.iter().copied().collect();
}

/// Result of applying an update, sent back by the task that owns the probes.
#[derive(Debug)]
pub enum Outcome {
    Applied { epoch: Option<u32>, detail: String },
    Failed(String),
    RolledBack(String),
}

/// A verified bundle, ready to apply.
pub struct Update {
    pub version: u64,
    pub rules: Option<RulesBundle>,
    /// Downloaded and checked probe object for this architecture.
    pub probes: Option<PathBuf>,
    pub reply: oneshot::Sender<Outcome>,
}

pub struct OtaClient {
    pub cfg: OtaConfig,
    pub gateway_id: u64,
    pub base: String,
    pub key: [u8; 32],
    pub token: Option<Vec<u8>>,
    pub tls: Option<tokio_rustls::TlsConnector>,
    pub state: OtaStateFile,
    pub tx: mpsc::Sender<Update>,
    /// Versions that failed or were rejected (not retried until restart).
    skip: Vec<u64>,
}

impl OtaClient {
    pub fn new(cfg: OtaConfig, store_url: &str, gateway_id: u64, token: Option<Vec<u8>>, ca_file: Option<&Path>, tx: mpsc::Sender<Update>) -> anyhow::Result<Self> {
        let base = cfg.base_url(store_url)?;
        let tls = if base.starts_with("https://") { Some(crate::uplink::tls_connector(ca_file)?) } else { None };
        Ok(Self {
            key: cfg.key()?,
            state: OtaStateFile::load(&cfg.dir)?,
            cfg,
            gateway_id,
            base,
            token,
            tls,
            tx,
            skip: Vec::new(),
        })
    }

    pub async fn run(mut self) {
        tracing::info!(store = %self.base, running = self.state.version, key = ota::key_id(&self.key), "OTA updates enabled");
        loop {
            match self.poll_once().await {
                Ok(Some(r)) => tracing::info!(version = r.version, state = ?r.state, detail = %r.detail, "OTA update"),
                Ok(None) => {}
                Err(e) => tracing::debug!("OTA poll failed: {e:#}"),
            }
            tokio::time::sleep(Duration::from_secs(self.cfg.poll_secs.max(1))).await;
        }
    }

    async fn get(&self, path: &str) -> anyhow::Result<crate::http::Response> {
        crate::http::request("GET", &format!("{}{path}", self.base), &[], &[], self.tls.as_ref()).await
    }

    /// Check for a newer bundle and apply it. Returns the report sent.
    pub async fn poll_once(&mut self) -> anyhow::Result<Option<OtaReport>> {
        let r = self.get(&format!("/api/ota/{:016x}/manifest", self.gateway_id)).await?;
        if r.status == 204 || r.status == 404 {
            return Ok(None);
        }
        if r.status != 200 {
            bail!("manifest: HTTP {}", r.status);
        }
        let signed: SignedManifest = serde_json::from_slice(&r.body).context("manifest response")?;
        // Version before verifying, only to report and skip it.
        let claimed = serde_json::from_str::<serde_json::Value>(&signed.manifest)
            .ok()
            .and_then(|v| v["version"].as_u64())
            .unwrap_or(0);
        if claimed <= self.state.version || self.skip.contains(&claimed) {
            return Ok(None);
        }
        let m = match signed.verify(&self.key) {
            Ok(m) => m,
            Err(e) => return self.finish(claimed, OtaState::Rejected, e.to_string(), None).await.map(Some),
        };
        if !m.applies_to(self.gateway_id) {
            return Ok(None);
        }
        let probes = match self.download_probes(&m).await {
            Ok(p) => p,
            Err(e) => return self.finish(m.version, OtaState::Rejected, format!("{e:#}"), None).await.map(Some),
        };
        if m.rules.is_none() && probes.is_none() {
            self.state.version = m.version;
            self.state.save(&self.cfg.dir)?;
            let detail = format!("nothing for {} in this bundle", std::env::consts::ARCH);
            return self.finish(m.version, OtaState::Applied, detail, None).await.map(Some);
        }
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(Update { version: m.version, rules: m.rules.clone(), probes: probes.clone(), reply })
            .await
            .map_err(|_| anyhow!("probe task is gone"))?;
        let outcome = tokio::time::timeout(Duration::from_secs(300), rx)
            .await
            .map_err(|_| anyhow!("update did not finish in 5 minutes"))?
            .map_err(|_| anyhow!("probe task dropped the update"))?;
        let report = match outcome {
            Outcome::Applied { epoch, detail } => {
                self.state.version = m.version;
                if m.rules.is_some() {
                    self.state.rules = m.rules.clone();
                }
                if probes.is_some() {
                    self.state.probes = probes;
                }
                self.state.save(&self.cfg.dir)?;
                self.finish(m.version, OtaState::Applied, detail, epoch).await?
            }
            Outcome::Failed(e) => self.finish(m.version, OtaState::Failed, e, None).await?,
            Outcome::RolledBack(e) => self.finish(m.version, OtaState::RolledBack, e, None).await?,
        };
        Ok(Some(report))
    }

    async fn download_probes(&self, m: &Manifest) -> anyhow::Result<Option<PathBuf>> {
        let Some(a) = m.probe_for(std::env::consts::ARCH) else {
            return Ok(None);
        };
        let r = self.get(&format!("/api/ota/files/{}/{}", m.version, a.file)).await?;
        if r.status != 200 {
            bail!("downloading {}: HTTP {}", a.file, r.status);
        }
        if r.body.len() as u64 != a.size || ota::sha256_hex(&r.body) != a.sha256 {
            bail!("{} does not match the manifest's size and SHA-256", a.file);
        }
        check_bpf_object(&r.body)?;
        let dir = self.cfg.dir.join("probes");
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(format!("{}-{}", m.version, a.file));
        std::fs::write(&path, &r.body)?;
        Ok(Some(path))
    }

    async fn finish(&mut self, version: u64, state: OtaState, detail: String, epoch: Option<u32>) -> anyhow::Result<OtaReport> {
        if state != OtaState::Applied {
            self.skip.push(version);
            tracing::warn!(version, ?state, "OTA update not applied: {detail}");
        }
        let report = OtaReport {
            gateway: format!("{:016x}", self.gateway_id),
            version,
            state,
            detail,
            epoch,
            running_version: self.state.version,
            wall_ns: crate::clock::wall_ns(),
        };
        let body = serde_json::to_vec(&report)?;
        let mut headers = vec![("Content-Type", "application/json".to_string())];
        if let Some(t) = &self.token {
            headers.push((ota::MAC_HEADER, ota::body_mac(t, &body)));
        }
        let url = format!("{}/api/ota/{:016x}/status", self.base, self.gateway_id);
        match crate::http::request("POST", &url, &headers, &body, self.tls.as_ref()).await {
            Ok(r) if r.status / 100 == 2 => {}
            Ok(r) => tracing::warn!(status = r.status, "store refused the OTA report"),
            Err(e) => tracing::warn!("could not report OTA result: {e:#}"),
        }
        Ok(report)
    }
}

/// A probe object must be a little-endian 64-bit ELF for the BPF machine.
pub fn check_bpf_object(b: &[u8]) -> anyhow::Result<()> {
    const EM_BPF: u16 = 247;
    if b.len() < 64 || &b[..4] != b"\x7fELF" || b[4] != 2 || b[5] != 1 {
        bail!("not a 64-bit little-endian ELF object");
    }
    let machine = u16::from_le_bytes([b[18], b[19]]);
    if machine != EM_BPF {
        bail!("ELF machine {machine} is not BPF");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_url_and_object_checks() {
        let c = OtaConfig::default();
        assert_eq!(c.base_url("ws://store:7070/ingest").unwrap(), "http://store:7070");
        assert_eq!(c.base_url("wss://twin.example.com/ingest").unwrap(), "https://twin.example.com");
        assert!(c.base_url("mqttsn://store:1884").is_err());
        let c = OtaConfig { url: Some("http://store:7070/".into()), ..Default::default() };
        assert_eq!(c.base_url("mqttsn://store:1884").unwrap(), "http://store:7070");
        let mut elf = vec![0u8; 64];
        elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
        elf[18] = 247;
        assert!(check_bpf_object(&elf).is_ok());
        elf[18] = 62; // x86-64
        assert!(check_bpf_object(&elf).is_err());
        assert!(check_bpf_object(b"#!/bin/sh").is_err());
    }
}
