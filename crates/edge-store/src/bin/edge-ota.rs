//! Operator tool for over-the-air updates: make a signing key, publish
//! signed bundles of rules and probe objects into a store's `--ota-dir`,
//! and list what is published.
//!
//! ```text
//! edge-ota keygen --out /secure/ota
//! edge-ota publish --key /secure/ota.key --dir /var/lib/edge-store/ota \
//!     --version 2 --rules rules.toml --probes x86_64=edge-probes --notes "tighter allowlist"
//! edge-ota list --dir /var/lib/edge-store/ota --public-key /secure/ota.pub
//! ```

use anyhow::{bail, Context};
use clap::{Parser, Subcommand};
use edge_common::ota::{self, RulesBundle};
use edge_store::ota::{manifest_for, OtaRepo};
use std::path::PathBuf;

#[derive(Parser)]
#[command(about = "Sign and publish over-the-air bundles of eBPF probes and rules")]
struct Args {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create an Ed25519 key pair: OUT.key (secret, keep it off the store)
    /// and OUT.pub (goes into every agent's `[ota] public_key`).
    Keygen {
        /// Path prefix of the two key files.
        #[arg(long)]
        out: PathBuf,
    },
    /// Sign and write a bundle into the store's OTA directory.
    Publish {
        /// Secret key from `keygen`.
        #[arg(long)]
        key: PathBuf,
        /// The store's --ota-dir.
        #[arg(long)]
        dir: PathBuf,
        /// Bundle version: higher than every published one. Default: next.
        #[arg(long)]
        version: Option<u64>,
        /// Rules (TOML): policies, connect_allow and critical_can_ids,
        /// as in agent.toml. They replace the gateway's rules.
        #[arg(long)]
        rules: Option<PathBuf>,
        /// Probe object for one architecture: ARCH=PATH (x86_64, aarch64).
        /// Repeat for more architectures.
        #[arg(long, value_name = "ARCH=PATH")]
        probes: Vec<String>,
        /// Only these gateways (hex ids); all if none.
        #[arg(long = "gateway")]
        gateways: Vec<String>,
        /// Free text shown in `list`, the API and agent logs.
        #[arg(long, default_value = "")]
        notes: String,
    },
    /// List published bundles, verifying them if a public key is given.
    List {
        /// The store's --ota-dir.
        #[arg(long)]
        dir: PathBuf,
        /// Public key file from `keygen` (.pub): check every bundle's signature.
        #[arg(long)]
        public_key: Option<PathBuf>,
    },
}

fn main() -> anyhow::Result<()> {
    match Args::parse().cmd {
        Cmd::Keygen { out } => {
            let mut secret = [0u8; 32];
            getrandom::fill(&mut secret).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
            let public = ota::public_key(&secret);
            let key_path = out.with_extension("key");
            let pub_path = out.with_extension("pub");
            if key_path.exists() {
                bail!("{} exists; not overwriting a signing key", key_path.display());
            }
            {
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&key_path)?;
                writeln!(f, "# edge-ota signing key {}: keep secret, off the store", ota::key_id(&public))?;
                writeln!(f, "{}", ota::hex(&secret))?;
            }
            std::fs::write(&pub_path, format!("# edge-ota public key {}\n{}\n", ota::key_id(&public), ota::hex(&public)))?;
            println!("secret key: {} (mode 600)", key_path.display());
            println!("public key: {}  ->  agent.toml [ota] public_key = \"{}\"", pub_path.display(), ota::hex(&public));
        }
        Cmd::Publish { key, dir, version, rules, probes, gateways, notes } => {
            let secret = ota::parse_key(&std::fs::read_to_string(&key).with_context(|| format!("reading {}", key.display()))?)?;
            let repo = OtaRepo::open(&dir)?;
            let version = version.unwrap_or_else(|| repo.bundles().last().map_or(1, |b| b.version + 1));
            let rules: Option<RulesBundle> = match &rules {
                Some(p) => Some(
                    toml::from_str(&std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?)
                        .with_context(|| format!("parsing {}", p.display()))?,
                ),
                None => None,
            };
            let mut objs = Vec::new();
            for spec in &probes {
                let (arch, path) = spec.split_once('=').context("--probes takes ARCH=PATH")?;
                if !matches!(arch, "x86_64" | "aarch64" | "arm" | "riscv64") {
                    bail!("unknown architecture '{arch}'");
                }
                let data = std::fs::read(path).with_context(|| format!("reading {path}"))?;
                if data.len() < 20 || &data[..4] != b"\x7fELF" || u16::from_le_bytes([data[18], data[19]]) != 247 {
                    bail!("{path} is not an eBPF object");
                }
                objs.push((arch.to_string(), format!("edge-probes.{arch}"), data));
            }
            if rules.is_none() && objs.is_empty() {
                bail!("nothing to publish: give --rules and/or --probes");
            }
            let m = manifest_for(version, notes, gateways, rules, &objs);
            let files: Vec<(String, Vec<u8>)> = objs.into_iter().map(|(_, f, d)| (f, d)).collect();
            let out = repo.publish(&m, &secret, &files)?;
            println!(
                "published version {version} ({}) signed by {} to {}",
                [m.rules.as_ref().map(|_| "rules".to_string()), (!m.probes.is_empty()).then(|| format!("probes for {}", m.probes.iter().map(|p| p.arch.as_str()).collect::<Vec<_>>().join(", ")))]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join(" and "),
                ota::key_id(&ota::public_key(&secret)),
                out.display()
            );
        }
        Cmd::List { dir, public_key } => {
            let pk = match &public_key {
                Some(p) => Some(ota::parse_key(&std::fs::read_to_string(p)?)?),
                None => None,
            };
            for b in OtaRepo::open(&dir)?.bundles() {
                let check = match &pk {
                    Some(k) => match b.signed.verify(k) {
                        Ok(_) => "signature ok".to_string(),
                        Err(e) => format!("INVALID: {e}"),
                    },
                    None => format!("key {}", b.signed.key_id),
                };
                let m = &b.manifest;
                println!(
                    "v{:<5} {}  rules: {:<3}  probes: {:<16}  gateways: {:<20}  {}",
                    b.version,
                    check,
                    if m.rules.is_some() { "yes" } else { "no" },
                    if m.probes.is_empty() { "-".into() } else { m.probes.iter().map(|p| p.arch.as_str()).collect::<Vec<_>>().join(",") },
                    if m.gateways.is_empty() { "all".into() } else { m.gateways.join(",") },
                    m.notes
                );
            }
        }
    }
    Ok(())
}
