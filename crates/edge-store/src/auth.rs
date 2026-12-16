//! Login for the web UI and the read API.
//!
//! Enabled with `edge-store --auth auth.toml`. People sign in with a name and
//! password (Argon2id hashes in the file) and get a session cookie; scripts
//! and Prometheus use API tokens (`Authorization: Bearer <token>`, stored as
//! SHA-256 hashes). Two roles:
//!
//! * `viewer`: everything that reads: the UI, the read API, counterfactual
//!   replays (they change nothing), `/metrics`.
//! * `operator`: also actions with side effects (`POST /api/notify/test`).
//!
//! Agents are not affected: ingest and the over-the-air endpoints they use are
//! authenticated with the gateway tokens (`--tokens`) as before.
//!
//! ```toml
//! session_hours = 12
//!
//! [[user]]
//! name = "alice"
//! role = "operator"
//! password_hash = "$argon2id$v=19$m=19456,t=2,p=1$..."   # edge-auth user alice
//!
//! [[token]]
//! name = "prometheus"
//! role = "viewer"
//! hash = "sha256:..."                                     # edge-auth token prometheus
//! ```
//!
//! Sessions are stateless: the cookie carries the user, role, expiry and a
//! tag of the user's password hash, signed with a key kept in
//! `<data>/auth.key`. Changing a user's password or removing the user ends
//! their sessions (the file is re-read when it changes); deleting `auth.key`
//! ends everyone's.

use anyhow::{anyhow, bail, Context};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use hmac::Mac;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const COOKIE: &str = "edge_session";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Viewer,
    Operator,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Operator => "operator",
        }
    }
    fn parse(s: &str) -> Option<Role> {
        match s {
            "viewer" => Some(Role::Viewer),
            "operator" => Some(Role::Operator),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserEntry {
    pub name: String,
    pub role: Role,
    pub password_hash: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenEntry {
    pub name: String,
    pub role: Role,
    /// `sha256:<hex>` of the token.
    pub hash: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    #[serde(default = "default_session_hours")]
    pub session_hours: u64,
    #[serde(default, rename = "user")]
    pub users: Vec<UserEntry>,
    #[serde(default, rename = "token")]
    pub tokens: Vec<TokenEntry>,
}

fn default_session_hours() -> u64 {
    12
}

impl AuthConfig {
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let c: AuthConfig = toml::from_str(text)?;
        if c.users.is_empty() && c.tokens.is_empty() {
            bail!("no [[user]] or [[token]] entries: nobody could sign in");
        }
        let mut names = std::collections::BTreeSet::new();
        for u in &c.users {
            if u.name.is_empty() || u.name.contains(['|', ' ']) {
                bail!("user name '{}' must be non-empty without spaces or '|'", u.name);
            }
            if !names.insert(&u.name) {
                bail!("user '{}' is listed twice", u.name);
            }
            PasswordHash::new(&u.password_hash).map_err(|e| anyhow!("user '{}': bad password_hash: {e}", u.name))?;
        }
        for t in &c.tokens {
            let hex = t.hash.strip_prefix("sha256:").ok_or_else(|| anyhow!("token '{}': hash must be sha256:<hex>", t.name))?;
            if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!("token '{}': hash must be sha256: and 64 hex digits", t.name);
            }
        }
        if c.session_hours == 0 {
            bail!("session_hours must be at least 1");
        }
        Ok(c)
    }
}

/// Who is making a request.
#[derive(Clone, Debug, Serialize)]
pub struct Principal {
    pub name: String,
    pub role: Role,
    /// "session" or "token".
    pub via: &'static str,
}

pub struct Auth {
    path: PathBuf,
    cfg: RwLock<(AuthConfig, Option<SystemTime>)>,
    key: [u8; 32],
    /// Mark session cookies Secure (the store serves HTTPS).
    pub secure_cookie: bool,
    failures: Mutex<HashMap<String, (u32, Instant)>>,
}

/// Failed logins per user name before a lockout, and its length.
const MAX_FAILURES: u32 = 5;
const LOCKOUT: Duration = Duration::from_secs(60);

impl Auth {
    /// Load the users file; the session key lives in `<data>/auth.key`
    /// (created on first use, mode 0600).
    pub fn load(path: &Path, data_dir: &Path, secure_cookie: bool) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let cfg = AuthConfig::parse(&text).with_context(|| format!("parsing {}", path.display()))?;
        let mtime = std::fs::metadata(path).and_then(|m| m.modified()).ok();
        Ok(Auth {
            path: path.to_path_buf(),
            cfg: RwLock::new((cfg, mtime)),
            key: session_key(data_dir)?,
            secure_cookie,
            failures: Mutex::new(HashMap::new()),
        })
    }

    #[cfg(test)]
    fn from_config(cfg: AuthConfig) -> Self {
        Auth {
            path: PathBuf::new(),
            cfg: RwLock::new((cfg, None)),
            key: [7; 32],
            secure_cookie: false,
            failures: Mutex::new(HashMap::new()),
        }
    }

    /// Re-read the users file if it changed (a bad edit keeps the old one).
    pub fn reload_if_changed(&self) {
        let Ok(m) = std::fs::metadata(&self.path).and_then(|m| m.modified()) else { return };
        if self.cfg.read().unwrap().1 == Some(m) {
            return;
        }
        match std::fs::read_to_string(&self.path).map_err(anyhow::Error::from).and_then(|t| AuthConfig::parse(&t)) {
            Ok(c) => {
                tracing::info!(users = c.users.len(), tokens = c.tokens.len(), "reloaded {}", self.path.display());
                *self.cfg.write().unwrap() = (c, Some(m));
            }
            Err(e) => {
                tracing::error!("{}: {e:#}; keeping the previous users", self.path.display());
                self.cfg.write().unwrap().1 = Some(m);
            }
        }
    }

    pub fn session_hours(&self) -> u64 {
        self.cfg.read().unwrap().0.session_hours
    }

    /// Check a password (slow on purpose: run it off the async runtime).
    /// `Err` carries the reason for the log; callers show one message.
    pub fn login(&self, name: &str, password: &str) -> Result<Principal, &'static str> {
        let now = Instant::now();
        {
            let f = self.failures.lock().unwrap();
            if let Some((n, at)) = f.get(name) {
                if *n >= MAX_FAILURES && now.duration_since(*at) < LOCKOUT {
                    return Err("locked out after repeated failures");
                }
            }
        }
        let user = self.cfg.read().unwrap().0.users.iter().find(|u| u.name == name).cloned();
        let ok = match &user {
            Some(u) => verify_password(password, &u.password_hash),
            None => {
                // Same work for unknown names, so timing does not tell them apart.
                let _ = verify_password(password, dummy_hash());
                false
            }
        };
        let mut f = self.failures.lock().unwrap();
        if ok {
            f.remove(name);
            let u = user.unwrap();
            return Ok(Principal { name: u.name, role: u.role, via: "session" });
        }
        let e = f.entry(name.to_string()).or_insert((0, now));
        if now.duration_since(e.1) >= LOCKOUT {
            *e = (0, now);
        }
        e.0 += 1;
        e.1 = now;
        if f.len() > 10_000 {
            f.retain(|_, (_, at)| now.duration_since(*at) < LOCKOUT);
        }
        Err("wrong name or password")
    }

    /// Check a bearer token.
    pub fn token(&self, token: &str) -> Option<Principal> {
        let want = token_hash(token);
        let cfg = self.cfg.read().unwrap();
        cfg.0
            .tokens
            .iter()
            .find(|t| constant_eq(t.hash.as_bytes(), want.as_bytes()))
            .map(|t| Principal { name: t.name.clone(), role: t.role, via: "token" })
    }

    /// The `Set-Cookie` value for a new session.
    pub fn session_cookie(&self, p: &Principal) -> String {
        let hours = self.session_hours();
        let exp = unix_now() + hours * 3600;
        let tag = self.password_tag(&p.name).unwrap_or_default();
        let payload = format!("v1|{}|{}|{exp}|{tag}", p.name, p.role.as_str());
        let value = format!("{}.{}", b64(payload.as_bytes()), self.mac(&payload));
        format!(
            "{COOKIE}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}{}",
            hours * 3600,
            if self.secure_cookie { "; Secure" } else { "" }
        )
    }

    /// The `Set-Cookie` value that ends a session in the browser.
    pub fn clear_cookie(&self) -> String {
        format!("{COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{}", if self.secure_cookie { "; Secure" } else { "" })
    }

    /// Check a session cookie value.
    pub fn session(&self, value: &str) -> Option<Principal> {
        let (p64, mac) = value.split_once('.')?;
        let payload = String::from_utf8(unb64(p64)?).ok()?;
        if !constant_eq(self.mac(&payload).as_bytes(), mac.as_bytes()) {
            return None;
        }
        let mut it = payload.split('|');
        let (v, name, role, exp, tag) = (it.next()?, it.next()?, it.next()?, it.next()?, it.next()?);
        if v != "v1" || it.next().is_some() || exp.parse::<u64>().ok()? <= unix_now() {
            return None;
        }
        // The user must still exist, with the same password and role.
        let role = Role::parse(role)?;
        let cfg = self.cfg.read().unwrap();
        let u = cfg.0.users.iter().find(|u| u.name == name)?;
        if u.role != role || password_tag(&u.password_hash) != tag {
            return None;
        }
        Some(Principal { name: name.to_string(), role, via: "session" })
    }

    fn password_tag(&self, name: &str) -> Option<String> {
        let cfg = self.cfg.read().unwrap();
        cfg.0.users.iter().find(|u| u.name == name).map(|u| password_tag(&u.password_hash))
    }

    fn mac(&self, payload: &str) -> String {
        let mut m = hmac::Hmac::<Sha256>::new_from_slice(&self.key).expect("any key length");
        m.update(payload.as_bytes());
        hex(&m.finalize().into_bytes())
    }
}

/// A hash of a random password, checked for unknown user names.
fn dummy_hash() -> &'static str {
    static H: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    H.get_or_init(|| {
        let mut b = [0u8; 16];
        let _ = getrandom::fill(&mut b);
        hash_password(&hex(&b)).unwrap_or_default()
    })
}

fn verify_password(password: &str, hash: &str) -> bool {
    match PasswordHash::new(hash) {
        Ok(h) => argon2::Argon2::default().verify_password(password.as_bytes(), &h).is_ok(),
        Err(_) => false,
    }
}

/// Argon2id hash (PHC string) of a password, for the users file.
pub fn hash_password(password: &str) -> anyhow::Result<String> {
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|e| anyhow!("no randomness: {e}"))?;
    let salt = SaltString::encode_b64(&salt).map_err(|e| anyhow!("{e}"))?;
    Ok(argon2::Argon2::default().hash_password(password.as_bytes(), &salt).map_err(|e| anyhow!("{e}"))?.to_string())
}

/// A new random API token and the hash that goes into the users file.
pub fn new_token() -> anyhow::Result<(String, String)> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|e| anyhow!("no randomness: {e}"))?;
    let token = format!("et_{}", hex(&b));
    let hash = token_hash(&token);
    Ok((token, hash))
}

pub fn token_hash(token: &str) -> String {
    format!("sha256:{}", hex(&Sha256::digest(token.as_bytes())))
}

fn password_tag(password_hash: &str) -> String {
    hex(&Sha256::digest(password_hash.as_bytes())[..8])
}

fn session_key(data_dir: &Path) -> anyhow::Result<[u8; 32]> {
    let p = data_dir.join("auth.key");
    if let Ok(b) = std::fs::read(&p) {
        if let Ok(k) = <[u8; 32]>::try_from(b.as_slice()) {
            return Ok(k);
        }
        tracing::warn!("{} is not 32 bytes; making a new session key", p.display());
    }
    let mut k = [0u8; 32];
    getrandom::fill(&mut k).map_err(|e| anyhow!("no randomness: {e}"))?;
    std::fs::create_dir_all(data_dir)?;
    let tmp = p.with_extension("tmp");
    {
        use std::io::Write;
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let mut f = o.open(&tmp)?;
        f.write_all(&k)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, &p)?;
    Ok(k)
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..c.len() + 1 {
            out.push(B64[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

fn unb64(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| B64.iter().position(|&x| x == c).map(|v| v as u32);
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    for c in s.as_bytes().chunks(4) {
        if c.len() == 1 {
            return None;
        }
        let mut n = 0u32;
        for (i, &ch) in c.iter().enumerate() {
            n |= val(ch)? << (18 - 6 * i);
        }
        for i in 0..c.len() - 1 {
            out.push((n >> (16 - 8 * i)) as u8);
        }
    }
    Some(out)
}

/// The value of a cookie in a `Cookie` header.
pub fn cookie_value<'a>(header: &'a str, name: &str) -> Option<&'a str> {
    header.split(';').filter_map(|kv| kv.trim().split_once('=')).find(|(k, _)| *k == name).map(|(_, v)| v)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> (AuthConfig, String) {
        let (token, hash) = new_token().unwrap();
        let text = format!(
            r#"
session_hours = 1
[[user]]
name = "alice"
role = "operator"
password_hash = "{}"
[[user]]
name = "bob"
role = "viewer"
password_hash = "{}"
[[token]]
name = "prometheus"
role = "viewer"
hash = "{hash}"
"#,
            hash_password("correct horse").unwrap(),
            hash_password("battery staple").unwrap()
        );
        (AuthConfig::parse(&text).unwrap(), token)
    }

    #[test]
    fn passwords_tokens_and_sessions() {
        let (cfg, token) = config();
        let auth = Auth::from_config(cfg);

        let p = auth.login("alice", "correct horse").unwrap();
        assert_eq!((p.name.as_str(), p.role), ("alice", Role::Operator));
        assert!(auth.login("alice", "wrong").is_err());
        assert!(auth.login("mallory", "correct horse").is_err());

        let t = auth.token(&token).unwrap();
        assert_eq!((t.name.as_str(), t.role, t.via), ("prometheus", Role::Viewer, "token"));
        assert!(auth.token("et_0000").is_none());

        let set = auth.session_cookie(&p);
        assert!(set.contains("HttpOnly") && set.contains("SameSite=Strict"));
        let value = cookie_value(set.split(';').next().unwrap(), COOKIE).unwrap();
        let s = auth.session(value).unwrap();
        assert_eq!((s.name.as_str(), s.role), ("alice", Role::Operator));

        // Tampering with the payload (say, the role) breaks the signature.
        let (p64, mac) = value.split_once('.').unwrap();
        let forged = String::from_utf8(unb64(p64).unwrap()).unwrap().replace("|operator|", "|viewer|");
        assert!(auth.session(&format!("{}.{mac}", b64(forged.as_bytes()))).is_none());
        assert!(auth.session("garbage").is_none());

        // A new password ends existing sessions.
        auth.cfg.write().unwrap().0.users[0].password_hash = hash_password("new one").unwrap();
        assert!(auth.session(value).is_none());
    }

    #[test]
    fn repeated_failures_lock_the_name_out() {
        let (cfg, _) = config();
        let auth = Auth::from_config(cfg);
        for _ in 0..MAX_FAILURES {
            assert_eq!(auth.login("bob", "nope").unwrap_err(), "wrong name or password");
        }
        assert_eq!(auth.login("bob", "battery staple").unwrap_err(), "locked out after repeated failures");
        assert!(auth.login("alice", "correct horse").is_ok(), "other users are not affected");
    }

    #[test]
    fn base64_round_trips() {
        for s in ["", "a", "ab", "abc", "abcd", "v1|alice|operator|1700000000|0011223344556677"] {
            assert_eq!(unb64(&b64(s.as_bytes())).unwrap(), s.as_bytes());
        }
    }

    #[test]
    fn sample_file_parses() {
        let c = AuthConfig::parse(include_str!("../../../deploy/auth.example.toml")).unwrap();
        assert_eq!((c.users.len(), c.tokens.len(), c.session_hours), (2, 2, 12));
    }

    #[test]
    fn config_errors_are_explained() {
        assert!(AuthConfig::parse("session_hours = 2").unwrap_err().to_string().contains("nobody could sign in"));
        let e = AuthConfig::parse("[[user]]\nname = \"a\"\nrole = \"viewer\"\npassword_hash = \"plain\"").unwrap_err();
        assert!(e.to_string().contains("bad password_hash"), "{e}");
        let e = AuthConfig::parse("[[user]]\nname = \"a\"\nrole = \"admin\"\npassword_hash = \"x\"").unwrap_err();
        assert!(e.to_string().contains("unknown variant"), "{e}");
    }
}
