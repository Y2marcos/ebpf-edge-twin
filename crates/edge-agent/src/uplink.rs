//! WebSocket uplink to the event store. Sends WAL batches in order with a
//! bounded in-flight window, advances the WAL on acknowledgements, and
//! reconnects with exponential backoff. Survives any partition length the WAL
//! ring can hold.

use crate::clock;
use crate::wal::Wal;
use edge_common::Batch;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;
use tokio_tungstenite::tungstenite::Message;

const WINDOW: usize = 16;

#[derive(Default)]
pub struct UplinkStats {
    pub connected: AtomicBool,
    pub sent: AtomicU64,
    pub acked: AtomicU64,
    pub reconnects: AtomicU64,
}

#[derive(Deserialize)]
struct Reply {
    ack: Option<u64>,
    error: Option<String>,
}

pub async fn run(url: String, wal: Arc<Mutex<Wal>>, notify: Arc<Notify>, stats: Arc<UplinkStats>) {
    let mut backoff = Duration::from_millis(250);
    loop {
        match tokio_tungstenite::connect_async(url.as_str()).await {
            Ok((ws, _)) => {
                tracing::info!(%url, "uplink connected");
                stats.connected.store(true, Ordering::Relaxed);
                backoff = Duration::from_millis(250);
                if let Err(e) = session(ws, &wal, &notify, &stats).await {
                    tracing::warn!("uplink session ended: {e:#}");
                }
                stats.connected.store(false, Ordering::Relaxed);
                stats.reconnects.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => tracing::debug!("uplink connect failed: {e}"),
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

async fn session<S>(
    ws: tokio_tungstenite::WebSocketStream<S>,
    wal: &Mutex<Wal>,
    notify: &Notify,
    stats: &UplinkStats,
) -> anyhow::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut tx, mut rx) = ws.split();
    let mut next = wal.lock().unwrap().acked() + 1;
    let mut in_flight = 0usize;
    loop {
        // Fill the window from the WAL, oldest first.
        while in_flight < WINDOW {
            let item = {
                let w = wal.lock().unwrap();
                match w.pending().iter().find(|e| e.batch_id >= next).copied() {
                    Some(e) => Some((e.batch_id, w.read(&e)?)),
                    None => None,
                }
            };
            let Some((id, mut bytes)) = item else { break };
            Batch::patch_sent_wall_ns(&mut bytes, clock::wall_ns())?;
            tx.send(Message::Binary(bytes.into())).await?;
            stats.sent.fetch_add(1, Ordering::Relaxed);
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
                        wal.lock().unwrap().ack(id)?;
                        stats.acked.store(id, Ordering::Relaxed);
                        in_flight = in_flight.saturating_sub(1);
                    }
                }
                Some(Ok(Message::Close(_))) | None => anyhow::bail!("store closed the connection"),
                Some(Ok(_)) => {}
                Some(Err(e)) => return Err(e.into()),
            },
            _ = notify.notified() => {}
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
    }
}
