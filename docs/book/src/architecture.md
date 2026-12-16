# Architecture overview

The system has four layers. The first two run on the gateway, the last two on a host or in the cloud. One fixed-size record, the [`TelemetryEvent`](event-record.md), flows through all of them unchanged.

```text
 Gateway (Raspberry Pi CM4 / i.MX8M Plus / QEMU aarch64)                       Host or cloud
 ┌────────────────────────────────────────────────────────────┐             ┌──────────────────────────────────────┐
 │ kernel                                                     │             │ edge-store                           │
 │  can0 ──TC ingress/egress──► can_ingress / can_egress ─┐   │             │                                      │
 │  any skb ──tp_btf/kfree_skb──► kfree_skb ──────────────┼─► │             │  /ingest (WebSocket, TLS optional)   │
 │  syscalls ──raw_tp/sys_enter──► sys_enter ─────────────┘   │             │  udp :1884 (MQTT-SN)                 │
 │   maps: EVENTS (ringbuf), SEQ, STATS, SKB_LAYOUT, POLICY,  │             │     │ token check (HMAC-SHA256)      │
 │         CONNECT_ALLOW, CONNECT_ALLOW6, ALERT_SEEN          │             │     │ in order by prev_batch_id      │
 ├─────────────────────────── EVENTS ringbuf ─────────────────┤             │     │ exactly once by batch_id       │
 │ edge-agent (Tokio)                                         │             │     ▼                                │
 │  AsyncFd drain ─► load shedder ─► batcher ─► WAL ring ─────┼─ WebSocket ►│  reorder window (+ journal)          │
 │  (epoll wakeup)   (delta compress  (+ agent   (64 KiB      │  or MQTT-SN │     │ strict (epoch, ktime, seq)     │
 │                    above 75% fill)  stats)     segments)   │  signed     │     ▼                                │
 │  BTF offset resolver, clock offset, uplink with backoff    │ ◄── acks ── │  segmented log ─► snapshots          │
 │                                                            │             │     │  LZ4 packing, disk budget      │
 │  OTA client: verify ─► rules into maps / switch probes ◄───┼─ bundles ── │     ▼                                │
 │              (pinned Ed25519 key)      (rollback)          │  reports ─► │  digital twin: seek, scrub,          │
 └────────────────────────────────────────────────────────────┘             │  counterfactual, root-cause hints    │
                                                                            │     │                                │
                       edge-ota publish (offline signing key) ─────────────►│  OTA bundles (--ota-dir)             │
                                                                            │  notifier ─► Slack, webhooks, email  │
                                                                            │  web UI, HTTP API, /metrics          │
                                                                            └──────────────────────────────────────┘
```

| Layer | Runtime | Responsibility | Constraint honoured |
|---|---|---|---|
| 1. [Kernel probes](probes.md) | `aya-ebpf`, `no_std` | Emit fixed-size events for CAN frames, drops and policy violations into one ring buffer | 512-byte stack, no heap, bounded loops only, events built in place inside the reserved ring-buffer slot |
| 2. [Edge agent](agent.md) | Rust, aya, Tokio | Drain, stamp clock offsets, shed load, batch, persist, sign, stream; apply signed updates | Keeps recording through network partitions; the WAL is bounded and flash-friendly |
| 3. [Event store](store.md) | Rust, axum, rustls | Immutable per-gateway streams, snapshots, retention, authentication, notifications, update distribution | Strict monotonic order by kernel time and sequence id, exactly-once ingest on TCP and UDP, bounded disk |
| 4. [Digital twin](twin.md) | Rust (pure) + web UI | Rebuild state at any instant, detect anomalies, explain alerts, replay incidents against new rules | The transition function reads nothing but its inputs |

## The life of one CAN frame

1. A frame arrives on `can0`. The TC classifier sees the `sk_buff`, reserves 96 bytes in the ring buffer, fills in the CAN id, flags and data, takes the next sequence id and submits the record. It returns `TC_ACT_UNSPEC`, so forwarding is untouched.
2. The agent's drain task wakes up through epoll, copies the record out and passes it to the load shedder. Below 75% ring fill it goes through; above, it goes through only if its payload changed or 100 ms passed.
3. The batcher collects up to 512 events or 20 ms, appends an agent stats marker, and writes the batch to the WAL, which the uplink reads from; the batch stays there until the store acknowledges it.
4. The uplink stamps the batch with its send time and the id of the batch before it, signs it with the gateway's token and sends it over WebSocket or MQTT-SN.
5. The store checks the signature, ignores the batch if it has been applied before, holds it if its predecessor is missing, and otherwise writes its events to the reorder journal and acknowledges it. The agent then forgets it.
6. After 50 ms of kernel time in the reorder window, the event is committed to the gateway's log in `(epoch, timestamp_ns, seq_id)` order and applied to the live twin, which decodes its signals through the DBC, updates the learned baselines and checks the rules.
7. If the frame completes an anomaly, the twin raises an alert with its onset; the alert goes into the alert index and, on live data, to the notifier.
8. Later, an operator scrubs to that moment: the store loads the nearest snapshot, replays the events after it, and returns the state. The frame's segment may have been packed with LZ4 by then, or retired by retention, in which case the oldest kept state stands in for it.

## Where the state lives

| State | Where | Lifetime |
|---|---|---|
| Ring buffer, maps (policies, allowlists, sequence counter, statistics) | Gateway kernel | Until the probes are unloaded |
| Write-ahead log, batch id, acknowledged position, epoch | Gateway, `wal.dir` | Until acknowledged; bounded ring |
| Applied over-the-air bundle and probe object | Gateway, `ota.dir` | Until a newer bundle is applied |
| Event log segments, snapshots, alert index, retention state | Store, `--data/gw-<id>/` | Until retention removes them |
| Over-the-air bundles and gateway reports | Store, `--ota-dir` and `--data/ota-status.json` | Until removed by an operator |
| Twin state at the head, cursors for scrubbing | Store memory | Rebuilt from snapshots and the log at start |

Nothing else is kept. In particular the twin has no state of its own beyond what can be rebuilt from the log, which is what makes seeking, counterfactual replay and retention with a base snapshot possible.

## Crates

```text
edge-common   no_std core: TelemetryEvent, map types, wire codec, MQTT-SN codec,
     │        synthetic traffic, over-the-air manifests and signatures (feature "ota")
     ├─────────────► probes/ (edge-probes, BPF target)
     ├─────────────► edge-agent
     └──► edge-twin ──► edge-store (+ edge-ota)
```

`edge-twin` depends only on `edge-common`, `serde` and a few pure libraries: no Tokio, no files, no clocks. `edge-store` wraps it with storage, networking and the UI; the agent never links it. The [Rust API documentation](rustdoc.md) covers every public item.
