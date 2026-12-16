//! MQTT-SN uplink over UDP, for links where TCP behaves badly (lossy LTE,
//! NB-IoT). Each WAL batch goes out as one QoS 1 PUBLISH. Batches are sent
//! go-back-N: up to `mqttsn_window` in flight, and when the oldest is not
//! acknowledged within `mqttsn_retry_ms` everything from the last acknowledged
//! batch is sent again. The store applies a batch only after the one it names
//! as its predecessor, so loss and reordering on the network never reorder or
//! duplicate the log.
//!
//! With `mqttsn+dtls://` the same datagrams travel inside DTLS 1.2: a PSK
//! handshake (identity: the gateway id; key: derived from the uplink token)
//! and AES-128-GCM records, so the link is encrypted as well as signed. A
//! lost session (store restart, NAT rebinding) shows up as missing acks and
//! leads to a new handshake.

use crate::uplink::Uplink;
use anyhow::{bail, Context};
use edge_common::mqttsn::{dtls_psk, msg_id_for, rc, Packet, DTLS_PSK_HINT};
use std::collections::VecDeque;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

pub async fn run(addr: String, dtls: bool, u: Uplink) {
    let mut backoff = Duration::from_millis(250);
    loop {
        match session(&addr, dtls, &u).await {
            Ok(()) => {}
            Err(e) => tracing::warn!("MQTT-SN uplink: {e:#}"),
        }
        if u.stats.connected.swap(false, Ordering::Relaxed) {
            u.stats.reconnects.fetch_add(1, Ordering::Relaxed);
            backoff = Duration::from_millis(250);
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

/// The datagram path: plain UDP or a DTLS session over it.
enum Link {
    Udp(UdpSocket),
    Dtls(Box<webrtc_dtls::conn::DTLSConn>),
}

impl Link {
    async fn send(&self, b: &[u8]) -> anyhow::Result<()> {
        match self {
            Link::Udp(s) => {
                s.send(b).await?;
            }
            Link::Dtls(d) => {
                d.write(b, None).await?;
            }
        }
        Ok(())
    }

    async fn recv(&self, buf: &mut [u8]) -> anyhow::Result<usize> {
        Ok(match self {
            Link::Udp(s) => s.recv(buf).await?,
            Link::Dtls(d) => d.read(buf, None).await?,
        })
    }
}

/// DTLS handshake as `client_id` over a connected socket.
async fn dtls_handshake(sock: UdpSocket, client_id: &str, token: &[u8]) -> anyhow::Result<webrtc_dtls::conn::DTLSConn> {
    use webrtc_dtls::cipher_suite::CipherSuiteId;
    use webrtc_dtls::config::{Config, ExtendedMasterSecretType};
    // webrtc-dtls builds a (here unused) certificate verifier from rustls's
    // process-wide provider; ring and aws-lc-rs are both compiled in.
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }
    let psk = dtls_psk(token);
    let cfg = Config {
        psk: Some(Arc::new(move |hint: &[u8]| -> Result<Vec<u8>, webrtc_dtls::Error> {
            if hint != DTLS_PSK_HINT {
                tracing::debug!(hint = %String::from_utf8_lossy(hint), "unexpected DTLS identity hint from the store");
            }
            Ok(psk.clone())
        })),
        psk_identity_hint: Some(client_id.as_bytes().to_vec()),
        cipher_suites: vec![CipherSuiteId::Tls_Psk_With_Aes_128_Gcm_Sha256],
        extended_master_secret: ExtendedMasterSecretType::Require,
        // Only used for certificates, which PSK sessions do not have.
        server_name: "edge-store".into(),
        ..Default::default()
    };
    let conn: Arc<dyn webrtc_util::Conn + Send + Sync> = Arc::new(sock);
    match tokio::time::timeout(Duration::from_secs(30), webrtc_dtls::conn::DTLSConn::new(conn, cfg, true, None)).await {
        Ok(r) => Ok(r.context("DTLS handshake failed (is this gateway in the store's tokens file, with the same token?)")?),
        Err(_) => bail!("DTLS handshake timed out"),
    }
}

/// Send `pkt` and wait for a reply that `want` accepts, retrying a few times.
async fn request<T>(
    sock: &Link,
    pkt: &Packet<'_>,
    retry: Duration,
    mut want: impl FnMut(&Packet<'_>) -> Option<T>,
) -> anyhow::Result<T> {
    let bytes = pkt.encode()?;
    let mut buf = vec![0u8; 2048];
    for _ in 0..5 {
        sock.send(&bytes).await?;
        let deadline = Instant::now() + retry;
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            let Ok(r) = tokio::time::timeout(left, sock.recv(&mut buf)).await else { break };
            if let Ok(p) = Packet::decode(&buf[..r?]) {
                if let Some(t) = want(&p) {
                    return Ok(t);
                }
            }
        }
    }
    bail!("no answer from the MQTT-SN endpoint")
}

struct InFlight {
    batch_id: u64,
    /// Predecessor it was sent after (kept for retransmission).
    prev: u64,
    msg_id: u16,
    sent: Instant,
}

async fn session(addr: &str, dtls: bool, u: &Uplink) -> anyhow::Result<()> {
    let target = tokio::net::lookup_host(addr).await?.next().with_context(|| format!("cannot resolve {addr}"))?;
    let udp = UdpSocket::bind(if target.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await?;
    udp.connect(target).await?;
    let retry = Duration::from_millis(u.settings.mqttsn_retry_ms.max(50));
    let client_id = format!("{:016x}", u.gateway_id);
    let sock = if dtls {
        let token = u.token.as_deref().context("mqttsn+dtls:// needs an uplink token")?;
        let d = dtls_handshake(udp, &client_id, token).await?;
        tracing::info!(%target, "DTLS session established");
        Link::Dtls(Box::new(d))
    } else {
        Link::Udp(udp)
    };

    let connack = Packet::Connect { clean: true, duration_s: u.settings.mqttsn_keepalive_s, client_id: &client_id };
    let code = request(&sock, &connack, retry, |p| match p {
        Packet::Connack { rc } => Some(*rc),
        _ => None,
    })
    .await?;
    if code != rc::ACCEPTED {
        bail!("CONNECT refused (return code {code})");
    }
    let topic = format!("edge/{client_id}/batches");
    let (topic_id, code) = request(&sock, &Packet::Register { topic_id: 0, msg_id: 1, topic: &topic }, retry, |p| match p {
        Packet::Regack { topic_id, msg_id: 1, rc } => Some((*topic_id, *rc)),
        _ => None,
    })
    .await?;
    if code != rc::ACCEPTED {
        bail!("REGISTER refused (return code {code})");
    }
    tracing::info!(%target, topic, "MQTT-SN uplink connected");
    u.stats.connected.store(true, Ordering::Relaxed);

    let window = u.settings.mqttsn_window.max(1);
    let keepalive = Duration::from_secs(u.settings.mqttsn_keepalive_s.max(1) as u64) / 2;
    let mut prev = u.wal.lock().unwrap().acked();
    let mut next = prev + 1;
    let mut in_flight: VecDeque<InFlight> = VecDeque::new();
    let mut last_send = Instant::now();
    let mut last_progress = Instant::now();
    let mut buf = vec![0u8; 2048];
    loop {
        while in_flight.len() < window {
            let Some((batch_id, data)) = u.prepare(next, prev)? else { break };
            let msg_id = msg_id_for(batch_id);
            if in_flight.is_empty() {
                last_progress = Instant::now();
            }
            sock.send(&Packet::Publish { qos: 1, topic_id, msg_id, data: &data }.encode()?).await?;
            u.stats.sent.fetch_add(1, Ordering::Relaxed);
            in_flight.push_back(InFlight { batch_id, prev, msg_id, sent: Instant::now() });
            last_send = Instant::now();
            prev = batch_id;
            next = batch_id + 1;
        }
        let wait = in_flight.front().map_or(keepalive, |f| retry.saturating_sub(f.sent.elapsed()));
        tokio::select! {
            r = sock.recv(&mut buf) => {
                let n = r?;
                match Packet::decode(&buf[..n]) {
                    Ok(Packet::Puback { msg_id, rc: code, .. }) => {
                        if code == rc::NOT_SUPPORTED || code == rc::INVALID_TOPIC {
                            bail!("store refused a batch (return code {code}): check the token and the store log");
                        }
                        if code == rc::ACCEPTED {
                            // Acks are cumulative: the store applies batches in order.
                            if let Some(pos) = in_flight.iter().position(|f| f.msg_id == msg_id) {
                                let id = in_flight[pos].batch_id;
                                in_flight.drain(..=pos);
                                u.ack(id)?;
                                last_progress = Instant::now();
                            }
                        }
                        // CONGESTION: a predecessor is missing; the timeout resends.
                    }
                    Ok(Packet::Disconnect) => bail!("store sent DISCONNECT"),
                    Ok(_) | Err(_) => {}
                }
            }
            _ = u.notify.notified() => {}
            _ = tokio::time::sleep(wait) => {
                if in_flight.front().is_some_and(|f| f.sent.elapsed() >= retry) {
                    if last_progress.elapsed() > retry * 20 {
                        bail!("no acknowledgement for {:?}, reconnecting", last_progress.elapsed());
                    }
                    // Resend the oldest unacknowledged batch. The store holds
                    // the ones that overtook it, and its next ack covers them.
                    let f = in_flight.front_mut().unwrap();
                    match u.prepare(f.batch_id, f.prev)? {
                        Some((id, data)) if id == f.batch_id => {
                            sock.send(&Packet::Publish { qos: 1, topic_id, msg_id: f.msg_id, data: &data }.encode()?).await?;
                            f.sent = Instant::now();
                            u.stats.resent.fetch_add(1, Ordering::Relaxed);
                        }
                        _ => {
                            // Recycled by the WAL meanwhile: start over from the last ack.
                            u.stats.resent.fetch_add(in_flight.len() as u64, Ordering::Relaxed);
                            in_flight.clear();
                            prev = u.wal.lock().unwrap().acked();
                            next = prev + 1;
                        }
                    }
                } else if in_flight.is_empty() && last_send.elapsed() >= keepalive {
                    sock.send(&Packet::Pingreq.encode()?).await?;
                    last_send = Instant::now();
                }
            }
        }
    }
}
