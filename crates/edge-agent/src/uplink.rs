//! Uplink to the event store. Sends WAL batches in order with a bounded
//! in-flight window, advances the WAL on acknowledgements, and reconnects with
//! exponential backoff, so it survives any partition the WAL ring can hold.
//!
//! Two transports: WebSocket over TCP (`ws://`, or `wss://` with TLS) and
//! MQTT-SN over UDP (`mqttsn://`, see [`crate::mqttsn`]). Before each send a
//! batch is stamped with its send time and the id of the batch sent before it
//! (so the store can apply batches strictly in order on any transport), and
//! signed with the gateway's token when one is configured.

use crate::clock;
use crate::config::UplinkSettings;
use crate::wal::Wal;
use anyhow::Context;
use edge_common::Batch;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio_rustls::rustls;
use tokio_tungstenite::tungstenite::Message;

#[derive(Default)]
pub struct UplinkStats {
    pub connected: AtomicBool,
    pub sent: AtomicU64,
    pub acked: AtomicU64,
    pub reconnects: AtomicU64,
    pub resent: AtomicU64,
}

/// Everything a transport needs.
pub struct Uplink {
    pub url: String,
    pub gateway_id: u64,
    pub settings: UplinkSettings,
    pub token: Option<Vec<u8>>,
    pub wal: Arc<Mutex<Wal>>,
    pub notify: Arc<Notify>,
    pub stats: Arc<UplinkStats>,
}

impl Uplink {
    /// Read the WAL batch with the smallest id >= `next`, stamp it for sending
    /// after `prev`, and sign it. Returns its id and the bytes to send.
    pub(crate) fn prepare(&self, next: u64, prev: u64) -> anyhow::Result<Option<(u64, Vec<u8>)>> {
        let (id, mut bytes) = {
            let w = self.wal.lock().unwrap();
            match w.pending().iter().find(|e| e.batch_id >= next).copied() {
                Some(e) => (e.batch_id, w.read(&e)?),
                None => return Ok(None),
            }
        };
        Batch::patch_for_send(&mut bytes, clock::wall_ns(), Some(prev))?;
        if let Some(key) = &self.token {
            Batch::sign(&mut bytes, key)?;
        }
        Ok(Some((id, bytes)))
    }

    pub(crate) fn ack(&self, id: u64) -> anyhow::Result<()> {
        self.wal.lock().unwrap().ack(id)?;
        self.stats.acked.store(id, Ordering::Relaxed);
        Ok(())
    }
}

pub async fn run(u: Uplink) {
    if let Some(addr) = u.url.strip_prefix("mqttsn://") {
        let addr = addr.trim_end_matches('/').to_string();
        return crate::mqttsn::run(addr, false, u).await;
    }
    if let Some(addr) = u.url.strip_prefix("mqttsn+dtls://") {
        let addr = addr.trim_end_matches('/').to_string();
        return crate::mqttsn::run(addr, true, u).await;
    }
    let tls = if u.url.starts_with("wss://") {
        match tls_connector(u.settings.ca_file.as_deref()) {
            Ok(t) => Some(t),
            Err(e) => {
                tracing::error!("uplink TLS setup failed: {e:#}");
                return;
            }
        }
    } else {
        None
    };
    let mut backoff = Duration::from_millis(250);
    loop {
        match connect(&u.url, tls.as_ref()).await {
            Ok(ws) => {
                tracing::info!(url = %u.url, "uplink connected");
                u.stats.connected.store(true, Ordering::Relaxed);
                backoff = Duration::from_millis(250);
                if let Err(e) = session(ws, &u).await {
                    tracing::warn!("uplink session ended: {e:#}");
                }
                u.stats.connected.store(false, Ordering::Relaxed);
                u.stats.reconnects.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => tracing::debug!("uplink connect failed: {e:#}"),
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// TLS client configuration: the given CA file, or the Web PKI roots.
pub fn tls_connector(ca_file: Option<&Path>) -> anyhow::Result<tokio_rustls::TlsConnector> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::CertificateDer;
    let mut roots = rustls::RootCertStore::empty();
    match ca_file {
        Some(p) => {
            for c in CertificateDer::pem_file_iter(p).with_context(|| format!("reading {}", p.display()))? {
                roots.add(c?)?;
            }
        }
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(cfg)))
}

async fn connect(
    url: &str,
    tls: Option<&tokio_rustls::TlsConnector>,
) -> anyhow::Result<tokio_tungstenite::WebSocketStream<Box<dyn Io>>> {
    let uri: tokio_tungstenite::tungstenite::http::Uri = url.parse().context("bad store_url")?;
    let host = uri.host().context("store_url has no host")?.trim_start_matches('[').trim_end_matches(']').to_string();
    let port = uri.port_u16().unwrap_or(if tls.is_some() { 443 } else { 80 });
    let tcp = TcpStream::connect((host.as_str(), port)).await?;
    tcp.set_nodelay(true)?;
    let io: Box<dyn Io> = match tls {
        Some(t) => {
            let name = rustls::pki_types::ServerName::try_from(host.clone())?;
            Box::new(t.connect(name, tcp).await.context("TLS handshake")?)
        }
        None => Box::new(tcp),
    };
    let (ws, _) = tokio_tungstenite::client_async(url, io).await?;
    Ok(ws)
}

#[derive(Deserialize)]
struct Reply {
    ack: Option<u64>,
    error: Option<String>,
}

async fn session<S>(ws: tokio_tungstenite::WebSocketStream<S>, u: &Uplink) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut tx, mut rx) = ws.split();
    let mut prev = u.wal.lock().unwrap().acked();
    let mut next = prev + 1;
    let mut in_flight = 0usize;
    loop {
        // Fill the window from the WAL, oldest first.
        while in_flight < u.settings.window.max(1) {
            let Some((id, bytes)) = u.prepare(next, prev)? else { break };
            tx.send(Message::Binary(bytes.into())).await?;
            u.stats.sent.fetch_add(1, Ordering::Relaxed);
            prev = id;
            next = id + 1;
            in_flight += 1;
        }
        tokio::select! {
            msg = rx.next() => match msg {
                Some(Ok(Message::Text(t))) => {
                    let r: Reply = serde_json::from_str(&t)?;
                    if let Some(e) = r.error {
                        anyhow::bail!("store rejected a batch: {e}");
                    }
                    if let Some(id) = r.ack {
                        u.ack(id)?;
                        in_flight = in_flight.saturating_sub(1);
                    }
                }
                Some(Ok(Message::Close(_))) | None => anyhow::bail!("store closed the connection"),
                Some(Ok(_)) => {}
                Some(Err(e)) => return Err(e.into()),
            },
            _ = u.notify.notified() => {}
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
    }
}
