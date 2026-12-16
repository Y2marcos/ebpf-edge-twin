//! Over-the-air bundles served by the store (`--ota-dir`), and the gateways'
//! reports of what they applied.
//!
//! Layout: `<ota-dir>/<version:010>/bundle.json` (a [`SignedManifest`]) plus
//! the files it names. Bundles are written by `edge-ota publish` on the
//! operator's machine, where the signing key stays; the store never sees the
//! key and cannot change a bundle without breaking its signature.

use edge_common::ota::{self, Manifest, OtaReport, SignedManifest};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub struct OtaRepo {
    dir: PathBuf,
}

#[derive(Clone, Debug)]
pub struct Bundle {
    pub version: u64,
    pub dir: PathBuf,
    pub signed: SignedManifest,
    pub manifest: Manifest,
}

/// Summary for `/api/ota`.
#[derive(Clone, Debug, Serialize)]
pub struct BundleInfo {
    pub version: u64,
    pub notes: String,
    pub created_wall_ns: u64,
    pub gateways: Vec<String>,
    pub has_rules: bool,
    pub probe_archs: Vec<String>,
    pub key_id: String,
}

impl From<&Bundle> for BundleInfo {
    fn from(b: &Bundle) -> Self {
        BundleInfo {
            version: b.version,
            notes: b.manifest.notes.clone(),
            created_wall_ns: b.manifest.created_wall_ns,
            gateways: b.manifest.gateways.clone(),
            has_rules: b.manifest.rules.is_some(),
            probe_archs: b.manifest.probes.iter().map(|p| p.arch.clone()).collect(),
            key_id: b.signed.key_id.clone(),
        }
    }
}

impl OtaRepo {
    pub fn open(dir: &Path) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        Ok(Self { dir: dir.to_path_buf() })
    }

    /// Every readable bundle, oldest first. The manifest is parsed but not
    /// verified here: agents verify it against their pinned key.
    pub fn bundles(&self) -> Vec<Bundle> {
        let mut out = Vec::new();
        let Ok(rd) = fs::read_dir(&self.dir) else {
            return out;
        };
        for e in rd.flatten() {
            let Some(version) = e.file_name().to_str().and_then(|n| n.parse::<u64>().ok()) else {
                continue;
            };
            let read = || -> Result<Bundle, String> {
                let b = fs::read(e.path().join("bundle.json")).map_err(|e| e.to_string())?;
                let signed: SignedManifest = serde_json::from_slice(&b).map_err(|e| e.to_string())?;
                let manifest: Manifest = serde_json::from_str(&signed.manifest).map_err(|e| e.to_string())?;
                manifest.check().map_err(|e| e.to_string())?;
                if manifest.version != version {
                    return Err(format!("directory says version {version}, manifest says {}", manifest.version));
                }
                Ok(Bundle { version, dir: e.path(), signed, manifest })
            };
            match read() {
                Ok(b) => out.push(b),
                Err(err) => tracing::warn!(dir = %e.path().display(), "skipping OTA bundle: {err}"),
            }
        }
        out.sort_by_key(|b| b.version);
        out
    }

    /// Newest bundle for this gateway.
    pub fn latest_for(&self, gateway_id: u64) -> Option<Bundle> {
        self.bundles().into_iter().rev().find(|b| b.manifest.applies_to(gateway_id))
    }

    /// A file of bundle `version`, by the name its manifest gives it.
    pub fn file(&self, version: u64, name: &str) -> io::Result<Vec<u8>> {
        let b = self
            .bundles()
            .into_iter()
            .find(|b| b.version == version)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such bundle"))?;
        if !b.manifest.probes.iter().any(|p| p.file == name) {
            return Err(io::Error::new(io::ErrorKind::NotFound, "no such file in the bundle"));
        }
        fs::read(b.dir.join(name))
    }

    /// Write a signed bundle (used by `edge-ota publish`). `files` are
    /// (name in bundle, contents); their hashes must already be in `m`.
    pub fn publish(&self, m: &Manifest, secret: &[u8; 32], files: &[(String, Vec<u8>)]) -> io::Result<PathBuf> {
        m.check().map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        if let Some(newest) = self.bundles().last().filter(|b| b.version >= m.version) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("version {} is not newer than the published {}", m.version, newest.version),
            ));
        }
        let signed = SignedManifest::sign(m, secret);
        let dir = self.dir.join(format!("{:010}", m.version));
        let tmp = self.dir.join(format!(".{:010}.tmp", m.version));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp)?;
        for (name, data) in files {
            fs::write(tmp.join(name), data)?;
        }
        fs::write(tmp.join("bundle.json"), serde_json::to_vec_pretty(&signed)?)?;
        fs::rename(&tmp, &dir)?;
        Ok(dir)
    }
}

/// Latest report of every gateway, persisted in `<data>/ota-status.json`.
pub struct OtaStatus {
    path: PathBuf,
    pub reports: BTreeMap<String, OtaReport>,
}

impl OtaStatus {
    pub fn open(data: &Path) -> Self {
        let path = data.join("ota-status.json");
        let reports = fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        Self { path, reports }
    }

    pub fn record(&mut self, r: OtaReport) -> io::Result<()> {
        self.reports.insert(r.gateway.clone(), r);
        let tmp = self.path.with_extension("json.tmp");
        fs::write(&tmp, serde_json::to_vec_pretty(&self.reports)?)?;
        fs::rename(tmp, &self.path)
    }
}

/// Build a manifest for the files given, hashing them.
pub fn manifest_for(
    version: u64,
    notes: String,
    gateways: Vec<String>,
    rules: Option<ota::RulesBundle>,
    probes: &[(String, String, Vec<u8>)],
) -> Manifest {
    Manifest {
        format: ota::MANIFEST_FORMAT,
        version,
        created_wall_ns: crate::server::wall_ns(),
        notes,
        gateways,
        rules,
        probes: probes
            .iter()
            .map(|(arch, file, data)| ota::ProbeArtifact {
                arch: arch.clone(),
                file: file.clone(),
                sha256: ota::sha256_hex(data),
                size: data.len() as u64,
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publish_list_target_and_serve_files() {
        let dir = tempfile::tempdir().unwrap();
        let repo = OtaRepo::open(dir.path()).unwrap();
        let secret = [3u8; 32];
        let obj = b"\x7fELF fake".to_vec();
        let m1 = manifest_for(1, "all".into(), vec![], Some(Default::default()), &[]);
        repo.publish(&m1, &secret, &[]).unwrap();
        let m2 = manifest_for(2, "one".into(), vec!["00000000000000aa".into()], None, &[("x86_64".into(), "p.o".into(), obj.clone())]);
        repo.publish(&m2, &secret, &[("p.o".into(), obj.clone())]).unwrap();
        assert!(repo.publish(&m1, &secret, &[]).is_err(), "versions only go up");

        assert_eq!(repo.bundles().len(), 2);
        assert_eq!(repo.latest_for(0xaa).unwrap().version, 2);
        assert_eq!(repo.latest_for(0xbb).unwrap().version, 1);
        let b = repo.latest_for(0xaa).unwrap();
        assert_eq!(b.signed.verify(&ota::public_key(&secret)).unwrap(), m2);
        assert_eq!(repo.file(2, "p.o").unwrap(), obj);
        assert!(repo.file(2, "bundle.json").is_err(), "only files the manifest names");
        assert!(repo.file(1, "p.o").is_err());
    }
}
