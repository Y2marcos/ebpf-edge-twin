//! MQTT-SN endpoint (UDP) for agents on lossy links. The store acts as the
//! MQTT-SN gateway for its own topic, `edge/<gateway id>/batches`: CONNECT,
//! REGISTER, QoS 1 PUBLISH of one batch each, PINGREQ, DISCONNECT. A PUBACK
//! is sent only once the batch is durably applied (or is a retransmission);
//! a batch whose predecessor has not arrived yet is answered with
//! "rejected: congestion", and the agent sends it again.

use crate::server::{IngestError, Ingested, Store};
use edge_common::mqttsn::{msg_id_for, rc, Packet};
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
