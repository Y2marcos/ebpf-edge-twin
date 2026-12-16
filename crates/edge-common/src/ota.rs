//! Over-the-air updates of the gateway's eBPF probes and rules.
//!
//! An operator signs a [`Manifest`] offline with an Ed25519 key (`edge-ota
//! publish`); the event store only serves it. Agents pin the public key, so
//! a compromised store cannot push probes or rules: an agent applies a bundle
//! only if the signature verifies, the version is newer than the one it runs,
//! the bundle targets it, and every file matches the SHA-256 in the manifest.
//!
//! A bundle carries rules (syscall allowlists, `connect()` allowlist and
//! critical CAN ids), applied to the running probes through their maps with
//! no reload, and/or compiled probe objects per CPU architecture, which the
//! agent loads next to the running ones, switches to (a new epoch), and rolls
//! back if the new probes stop delivering events.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::IpAddr;

pub const MANIFEST_FORMAT: u32 = 1;

/// One syscall allowlist entry: by name ("read", resolved on the gateway for
/// its own architecture) or by number.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SyscallRef {
    Nr(u32),
    Name(String),
}

/// Syscall policy of one service (same shape as `[[policies]]` in agent.toml).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySpec {
    /// Task comm (first 15 bytes of the executable name).
    pub comm: String,
    /// Expected UID; any UID if omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    /// Allowed syscalls.
    pub syscalls: Vec<SyscallRef>,
    /// Check `connect()` destinations against the connect allowlist.
    #[serde(default)]
    pub check_connect: bool,
}

/// Rules pushed to the running probes. They replace the ones from agent.toml.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesBundle {
    #[serde(default)]
    pub policies: Vec<PolicySpec>,
    #[serde(default)]
    pub connect_allow: Vec<IpAddr>,
    /// CAN keys that are never delta-compressed under load.
    #[serde(default)]
    pub critical_can_ids: Vec<u32>,
}

/// A compiled probe object for one architecture.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeArtifact {
    /// `std::env::consts::ARCH` of the gateways it is for: x86_64, aarch64.
    pub arch: String,
    /// File name inside the bundle.
    pub file: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: u32,
    /// Strictly increasing across the fleet. Agents never go back.
    pub version: u64,
    pub created_wall_ns: u64,
    #[serde(default)]
    pub notes: String,
    /// Gateway ids (hex) this bundle is for; every gateway if empty.
    #[serde(default)]
    pub gateways: Vec<String>,
    #[serde(default)]
    pub rules: Option<RulesBundle>,
    #[serde(default)]
    pub probes: Vec<ProbeArtifact>,
}

impl Manifest {
    pub fn applies_to(&self, gateway_id: u64) -> bool {
        self.gateways.is_empty()
            || self.gateways.iter().any(|g| u64::from_str_radix(g.trim_start_matches("0x"), 16).ok() == Some(gateway_id))
    }

    pub fn probe_for(&self, arch: &str) -> Option<&ProbeArtifact> {
        self.probes.iter().find(|p| p.arch == arch)
    }

    /// File names must be plain names inside the bundle directory.
    pub fn check(&self) -> Result<(), OtaError> {
        if self.format != MANIFEST_FORMAT {
            return Err(OtaError::Format(self.format));
        }
        for p in &self.probes {
            if p.file.is_empty() || p.file.contains(['/', '\\']) || p.file.starts_with('.') {
                return Err(OtaError::BadFile(p.file.clone()));
            }
        }
        Ok(())
    }
}

/// What the store serves: the manifest text exactly as signed, and the
/// signature over its bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedManifest {
    pub manifest: String,
    /// Ed25519 signature, hex.
    pub signature: String,
    /// [`key_id`] of the signing key.
    pub key_id: String,
}

#[derive(Debug)]
pub enum OtaError {
    Signature(String),
    Json(String),
    Format(u32),
    BadFile(String),
    Key(String),
}

impl std::fmt::Display for OtaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OtaError::Signature(k) => write!(f, "bad signature (manifest names key {k})"),
            OtaError::Json(e) => write!(f, "manifest: {e}"),
            OtaError::Format(v) => write!(f, "unsupported manifest format {v}"),
            OtaError::BadFile(n) => write!(f, "bad file name '{n}' in manifest"),
            OtaError::Key(e) => write!(f, "bad key: {e}"),
        }
    }
}

impl std::error::Error for OtaError {}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// Short id of a public key: first 8 bytes of its SHA-256, hex.
pub fn key_id(public_key: &[u8; 32]) -> String {
    hex(&Sha256::digest(public_key)[..8])
}

/// Parse a 32-byte key from hex (the format of `edge-ota keygen` files).
pub fn parse_key(text: &str) -> Result<[u8; 32], OtaError> {
    let line = text.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with('#')).unwrap_or("");
    unhex(line).and_then(|b| b.try_into().ok()).ok_or_else(|| OtaError::Key("expected 64 hex characters".into()))
}

pub fn public_key(secret: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(secret).verifying_key().to_bytes()
}

impl SignedManifest {
    pub fn sign(m: &Manifest, secret: &[u8; 32]) -> Self {
        let key = SigningKey::from_bytes(secret);
        let manifest = serde_json::to_string_pretty(m).expect("manifest serialises");
        let sig = key.sign(manifest.as_bytes());
        SignedManifest { manifest, signature: hex(&sig.to_bytes()), key_id: key_id(&key.verifying_key().to_bytes()) }
    }

    /// Check the signature against the pinned key, then parse.
    pub fn verify(&self, public_key: &[u8; 32]) -> Result<Manifest, OtaError> {
        let vk = VerifyingKey::from_bytes(public_key).map_err(|e| OtaError::Key(e.to_string()))?;
        let sig: [u8; 64] = unhex(&self.signature)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| OtaError::Signature(self.key_id.clone()))?;
        vk.verify(self.manifest.as_bytes(), &Signature::from_bytes(&sig))
            .map_err(|_| OtaError::Signature(self.key_id.clone()))?;
        let m: Manifest = serde_json::from_str(&self.manifest).map_err(|e| OtaError::Json(e.to_string()))?;
        m.check()?;
        Ok(m)
    }
}

/// Header carrying [`body_mac`] on agent requests to the store.
pub const MAC_HEADER: &str = "X-Edge-Signature";

/// `sha256=<hex HMAC-SHA256 of body>` with the gateway's uplink token.
pub fn body_mac(key: &[u8], body: &[u8]) -> String {
    use hmac::Mac;
    let mut m = hmac::Hmac::<Sha256>::new_from_slice(key).expect("any key length");
    m.update(body);
    format!("sha256={}", hex(&m.finalize().into_bytes()))
}

/// Constant-time check of a [`body_mac`] header value.
pub fn verify_body_mac(key: &[u8], body: &[u8], header: &str) -> bool {
    use hmac::Mac;
    let Some(tag) = header.trim().strip_prefix("sha256=").and_then(unhex) else {
        return false;
    };
    let mut m = hmac::Hmac::<Sha256>::new_from_slice(key).expect("any key length");
    m.update(body);
    m.verify_slice(&tag).is_ok()
}

/// Outcome of one update attempt, reported by the agent to the store.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtaState {
    /// Running the bundle's rules and probes.
    Applied,
    /// Could not be applied; the previous probes and rules stay.
    Failed,
    /// New probes loaded but stopped delivering events; the previous ones are back.
    RolledBack,
    /// Signature, target or checksum did not match; nothing was changed.
    Rejected,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtaReport {
    pub gateway: String,
    pub version: u64,
    pub state: OtaState,
    #[serde(default)]
    pub detail: String,
    /// Probe epoch after the update (a probe reload starts a new one).
    #[serde(default)]
    pub epoch: Option<u32>,
    /// Bundle version the gateway runs now.
    pub running_version: u64,
    pub wall_ns: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest() -> Manifest {
        Manifest {
            format: MANIFEST_FORMAT,
            version: 7,
            created_wall_ns: 1,
            notes: "tighten can-bridge".into(),
            gateways: vec!["00c0ffee00000002".into()],
            rules: Some(RulesBundle {
                policies: vec![PolicySpec {
                    comm: "can-bridge".into(),
                    uid: Some(1001),
                    syscalls: vec![SyscallRef::Name("read".into()), SyscallRef::Nr(1)],
                    check_connect: true,
                }],
                connect_allow: vec!["10.0.0.1".parse().unwrap()],
                critical_can_ids: vec![0x123],
            }),
            probes: vec![ProbeArtifact { arch: "x86_64".into(), file: "edge-probes.x86_64".into(), sha256: sha256_hex(b"x"), size: 1 }],
        }
    }

    #[test]
    fn signed_manifests_verify_only_with_their_key_and_unchanged() {
        let secret = [7u8; 32];
        let pk = public_key(&secret);
        let s = SignedManifest::sign(&manifest(), &secret);
        assert_eq!(s.verify(&pk).unwrap(), manifest());
        assert_eq!(s.key_id, key_id(&pk));
        assert!(matches!(s.verify(&public_key(&[8u8; 32])), Err(OtaError::Signature(_))));
        let mut tampered = s.clone();
        tampered.manifest = tampered.manifest.replace("\"version\": 7", "\"version\": 8");
        assert!(matches!(tampered.verify(&pk), Err(OtaError::Signature(_))));
        let mut bad = manifest();
        bad.probes[0].file = "../../etc/passwd".into();
        assert!(matches!(SignedManifest::sign(&bad, &secret).verify(&pk), Err(OtaError::BadFile(_))));
    }

    #[test]
    fn targeting_and_keys() {
        let m = manifest();
        assert!(m.applies_to(0x00c0ffee00000002) && !m.applies_to(3));
        assert!(Manifest { gateways: vec![], ..m.clone() }.applies_to(3));
        assert_eq!(m.probe_for("x86_64").unwrap().size, 1);
        assert!(m.probe_for("aarch64").is_none());
        let k = [0xABu8; 32];
        assert_eq!(parse_key(&format!("# comment\n{}\n", hex(&k))).unwrap(), k);
        assert!(parse_key("abc").is_err());
        let mac = body_mac(b"token-token-token", b"{}");
        assert!(verify_body_mac(b"token-token-token", b"{}", &mac));
        assert!(!verify_body_mac(b"token-token-token", b"{ }", &mac));
        assert!(!verify_body_mac(b"other-token-token", b"{}", &mac));
    }
}
