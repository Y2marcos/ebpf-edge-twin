//! MQTT-SN endpoint (UDP) for agents on lossy links. The store acts as the
//! MQTT-SN gateway for its own topic, `edge/<gateway id>/batches`: CONNECT,
//! REGISTER, QoS 1 PUBLISH of one batch each, PINGREQ, DISCONNECT. A PUBACK
//! is sent only once the batch is durably applied (or is a retransmission);
//! a batch whose predecessor has not arrived yet is answered with
//! "rejected: congestion", and the agent sends it again.
//!
//! [`serve_dtls`] speaks the same protocol inside DTLS 1.2 (`mqttsn+dtls://`
//! on the agent): every datagram is encrypted with AES-128-GCM under keys
//! from a PSK handshake. The PSK identity is the gateway id and the key is
//! derived from that gateway's token ([`edge_common::mqttsn::dtls_psk`]), so
//! only gateways in the tokens file can complete a handshake, and a session
//! may only CONNECT as the gateway it authenticated as.

use crate::server::{IngestError, Ingested, Store};
use anyhow::{bail, Context};
use edge_common::mqttsn::{dtls_psk, msg_id_for, rc, Packet, DTLS_PSK_HINT};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

struct Client {
    topics: HashMap<u16, String>,
    last_seen: Instant,
}

const CLIENT_IDLE: Duration = Duration::from_secs(600);

pub async fn serve(sock: UdpSocket, store: Arc<Store>) -> std::io::Result<()> {
    tracing::info!("MQTT-SN listening on udp://{}", sock.local_addr()?);
    let mut clients: HashMap<SocketAddr, Client> = HashMap::new();
    let mut buf = vec![0u8; 65_536];
    let mut last_sweep = Instant::now();
    loop {
        let (n, peer) = sock.recv_from(&mut buf).await?;
        let reply = match Packet::decode(&buf[..n]) {
            Ok(p) => handle(p, peer, &mut clients, &store).await,
            Err(e) => {
                tracing::debug!(%peer, "bad MQTT-SN datagram: {e}");
                None
            }
        };
        if let Some(r) = reply {
            if let Ok(bytes) = r.encode() {
                let _ = sock.send_to(&bytes, peer).await;
            }
        }
        if last_sweep.elapsed() > Duration::from_secs(60) {
            clients.retain(|_, c| c.last_seen.elapsed() < CLIENT_IDLE);
            last_sweep = Instant::now();
        }
    }
}

/// How long a DTLS handshake may take (flights are retransmitted on loss).
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// webrtc-dtls builds a (here unused) certificate verifier from rustls's
/// process-wide provider, and both ring and aws-lc-rs are compiled in: pick
/// aws-lc-rs, as everywhere else in the store.
fn ensure_crypto_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }
}

/// DTLS server settings: PSK only, AES-128-GCM, extended master secret.
pub fn dtls_config(store: Arc<Store>) -> webrtc_dtls::config::Config {
    use webrtc_dtls::cipher_suite::CipherSuiteId;
    use webrtc_dtls::config::{Config, ExtendedMasterSecretType};
    Config {
        psk: Some(Arc::new(move |identity: &[u8]| -> Result<Vec<u8>, webrtc_dtls::Error> {
            let gw = std::str::from_utf8(identity).ok().and_then(|h| u64::from_str_radix(h, 16).ok());
            match gw.and_then(|g| store.token(g)) {
                Some(token) => Ok(dtls_psk(&token)),
                None => Err(webrtc_dtls::Error::Other(format!("unknown PSK identity '{}'", String::from_utf8_lossy(identity)))),
            }
        })),
        psk_identity_hint: Some(DTLS_PSK_HINT.to_vec()),
        cipher_suites: vec![CipherSuiteId::Tls_Psk_With_Aes_128_Gcm_Sha256],
        extended_master_secret: ExtendedMasterSecretType::Require,
        ..Default::default()
    }
}

/// A DTLS ClientHello: handshake record (22), then handshake type 1 after
/// the 13-byte record header. Other datagrams from unknown peers (stale
/// sessions, noise) never allocate a connection.
fn is_client_hello(pkt: &[u8]) -> bool {
    pkt.len() > 13 && pkt[0] == 22 && pkt[13] == 1
}

/// Accept agents over MQTT-SN inside DTLS on `addr`. Needs gateway tokens.
pub async fn serve_dtls(addr: &str, store: Arc<Store>) -> anyhow::Result<()> {
    DtlsEndpoint::bind(addr, store).await?.run().await
}

/// A bound DTLS endpoint (bind first to learn the port, then run).
pub struct DtlsEndpoint {
    listener: Box<dyn webrtc_util::conn::Listener + Send + Sync>,
    local: SocketAddr,
    store: Arc<Store>,
}

impl DtlsEndpoint {
    pub async fn bind(addr: &str, store: Arc<Store>) -> anyhow::Result<Self> {
        use webrtc_util::conn::conn_udp_listener::ListenConfig;
        use webrtc_util::conn::Listener;
        ensure_crypto_provider();
        if !store.has_tokens() {
            bail!("MQTT-SN over DTLS needs --tokens: the session keys are derived from the gateway tokens");
        }
        let mut lc = ListenConfig {
            backlog: 1024,
            accept_filter: Some(Box::new(|pkt: &[u8]| {
                let ok = is_client_hello(pkt);
                Box::pin(async move { ok })
            })),
        };
        let sa: SocketAddr = tokio::net::lookup_host(addr).await?.next().with_context(|| format!("cannot resolve {addr}"))?;
        let listener = lc.listen(sa).await.with_context(|| format!("binding udp {addr}"))?;
        let local = listener.addr().await?;
        Ok(DtlsEndpoint { listener: Box::new(listener), local, store })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    pub async fn run(self) -> anyhow::Result<()> {
        tracing::info!("MQTT-SN over DTLS listening on udp://{}", self.local);
        loop {
            let (conn, peer) = self.listener.accept().await?;
            let s = self.store.clone();
            tokio::spawn(async move {
                if let Err(e) = dtls_session(conn, peer, s).await {
                    tracing::debug!(%peer, "DTLS session ended: {e:#}");
                }
            });
        }
    }
}

async fn dtls_session(
    conn: Arc<dyn webrtc_util::Conn + Send + Sync>,
    peer: SocketAddr,
    store: Arc<Store>,
) -> anyhow::Result<()> {
    let hs = webrtc_dtls::conn::DTLSConn::new(conn.clone(), dtls_config(store.clone()), false, None);
    let dtls = match tokio::time::timeout(HANDSHAKE_TIMEOUT, hs).await {
        Ok(Ok(d)) => d,
        Ok(Err(e)) => {
            let _ = conn.close().await;
            tracing::warn!(%peer, "DTLS handshake refused: {e}");
            return Ok(());
        }
        Err(_) => {
            let _ = conn.close().await;
            tracing::debug!(%peer, "DTLS handshake timed out");
            return Ok(());
        }
    };
    let identity = String::from_utf8_lossy(&dtls.connection_state().await.identity_hint).into_owned();
    tracing::info!(%peer, gateway = identity, "MQTT-SN DTLS session established");
    let mut clients: HashMap<SocketAddr, Client> = HashMap::new();
    let mut buf = vec![0u8; 65_536];
    let res = loop {
        let n = match tokio::time::timeout(CLIENT_IDLE, dtls.read(&mut buf, None)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => break Err(anyhow::Error::from(e)),
            Err(_) => break Ok(()),
        };
        let reply = match Packet::decode(&buf[..n]) {
            Ok(Packet::Connect { client_id, .. }) if !client_id.eq_ignore_ascii_case(&identity) => {
                tracing::warn!(%peer, identity, client_id, "MQTT-SN CONNECT as another gateway refused");
                Some(Packet::Connack { rc: rc::NOT_SUPPORTED })
            }
            Ok(p) => handle(p, peer, &mut clients, &store).await,
            Err(e) => {
                tracing::debug!(%peer, "bad MQTT-SN datagram: {e}");
                None
            }
        };
        if let Some(r) = reply {
            if let Ok(bytes) = r.encode() {
                if let Err(e) = dtls.write(&bytes, None).await {
                    break Err(e.into());
                }
            }
        }
    };
    let _ = dtls.close().await;
    res
}

async fn handle(
    p: Packet<'_>,
    peer: SocketAddr,
    clients: &mut HashMap<SocketAddr, Client>,
    store: &Arc<Store>,
) -> Option<Packet<'static>> {
    if let Some(c) = clients.get_mut(&peer) {
        c.last_seen = Instant::now();
    }
    match p {
        Packet::Connect { client_id, .. } => {
            tracing::info!(%peer, client_id, "MQTT-SN client connected");
            clients.insert(peer, Client { topics: HashMap::new(), last_seen: Instant::now() });
            Some(Packet::Connack { rc: rc::ACCEPTED })
        }
        Packet::Register { msg_id, topic, .. } => {
            let Some(c) = clients.get_mut(&peer) else {
                return Some(Packet::Regack { topic_id: 0, msg_id, rc: rc::NOT_SUPPORTED });
            };
            if !(topic.starts_with("edge/") && topic.ends_with("/batches")) {
                return Some(Packet::Regack { topic_id: 0, msg_id, rc: rc::INVALID_TOPIC });
            }
            let topic_id = match c.topics.iter().find(|(_, t)| t.as_str() == topic) {
                Some((id, _)) => *id,
                None => {
                    let id = c.topics.len() as u16 + 1;
                    c.topics.insert(id, topic.to_string());
                    id
                }
            };
            Some(Packet::Regack { topic_id, msg_id, rc: rc::ACCEPTED })
        }
        Packet::Publish { qos, topic_id, msg_id, data } => {
            let known = clients.get(&peer).is_some_and(|c| c.topics.contains_key(&topic_id));
            if !known {
                return (qos == 1).then_some(Packet::Puback { topic_id, msg_id, rc: rc::INVALID_TOPIC });
            }
            if qos == 2 {
                return Some(Packet::Puback { topic_id, msg_id, rc: rc::NOT_SUPPORTED });
            }
            let data = data.to_vec();
            let s = store.clone();
            // Datagrams are applied one at a time, in arrival order.
            let mut ack_msg = msg_id;
            let code = match tokio::task::spawn_blocking(move || s.ingest_bytes(&data)).await {
                Ok(Ok(Ingested::Ack(a))) => {
                    // Cumulative: acknowledge the highest batch now applied.
                    ack_msg = msg_id_for(a.ack);
                    rc::ACCEPTED
                }
                Ok(Ok(Ingested::OutOfOrder(_))) => rc::CONGESTION,
                Ok(Err(e @ (IngestError::Unauthorized(_) | IngestError::Decode(_)))) => {
                    tracing::warn!(%peer, "MQTT-SN batch refused: {e}");
                    rc::NOT_SUPPORTED
                }
                Ok(Err(e)) => {
                    tracing::error!(%peer, "MQTT-SN ingest failed: {e}");
                    rc::CONGESTION
                }
                Err(e) => {
                    tracing::error!("ingest task failed: {e}");
                    rc::CONGESTION
                }
            };
            (qos == 1).then_some(Packet::Puback { topic_id, msg_id: ack_msg, rc: code })
        }
        Packet::Pingreq => Some(Packet::Pingresp),
        Packet::Disconnect => {
            clients.remove(&peer);
            Some(Packet::Disconnect)
        }
        _ => None,
    }
}
