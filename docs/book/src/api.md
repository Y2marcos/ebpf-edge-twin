# HTTP API

The store serves everything on one port (`--listen`, default `0.0.0.0:7070`): agent ingest, the read API, the over-the-air endpoints, Prometheus metrics and the web UI. With `--tls-cert` and `--tls-key` the same routes are served over HTTPS and WSS.

Gateway ids in paths are 16 hex digits (`00c0ffee00000002`). Log indices are global and never change: retention removes the oldest events, but the remaining ones keep their indices, and every gateway response carries `first_index`, the oldest index still stored. Requests for earlier indices are clamped to it. Errors carry a 4xx or 5xx status and a JSON body `{"error": "..."}`.

## Authentication

With `--auth` (see [Security](security.md#sign-in-for-the-ui-and-api)) every route except agent ingest, the agent side of over-the-air updates and the sign-in itself needs either a session cookie from `/login` or an API token:

```sh
curl -H "Authorization: Bearer $EDGE_TOKEN" https://twin.example.internal:7070/api/gateways
```

Without credentials the API answers `401` with `WWW-Authenticate: Bearer` and `{"error": "sign in required"}`, and the UI page redirects to `/login`. A `viewer` calling an endpoint that changes something gets `403`. Without `--auth` the store is open and these checks are skipped.

| Method and path | Purpose |
|---|---|
| `GET /login` | Sign-in form |
| `POST /login` | Form fields `name` and `password`; sets the `edge_session` cookie and redirects to `/`, or back to `/login?error=1` |
| `POST /logout` | Clears the cookie |
| `GET /api/me` | `{"auth": true, "user": "ana", "role": "operator", "via": "session"}`, or `{"auth": false}` without `--auth` |

## Overview

| Method and path | Purpose |
|---|---|
| `GET /ingest` (WebSocket) | Agent ingest: binary batch frames in, acknowledgements out |
| `POST /api/ingest` | Agent ingest, one batch per request |
| `GET /api/gateways` | Every gateway: event counts, first and last keys, losses, disk usage, retention |
| `GET /api/fleet` | Every gateway's health, rate, loss counters, active conditions, disk and over-the-air state |
| `GET /api/gateways/{gw}/state` | Twin state at a log index or kernel timestamp |
| `GET /api/gateways/{gw}/timeline` | Activity per snapshot and every alert over the stored log |
| `GET /api/gateways/{gw}/events` | Raw decoded events |
| `GET /api/gateways/{gw}/explain` | Root-cause hint for one alert |
| `POST /api/gateways/{gw}/counterfactual` | Replay a range under production and candidate rules |
| `GET /api/syscalls/{arch}` | Syscall number to name for `x86_64` or `aarch64` |
| `GET /api/rules` | The production rules |
| `GET /api/metrics` | Twin sync latency |
| `GET /api/notify` | Notification sinks and their counters |
| `POST /api/notify/test` | Send a test notification to every sink |
| `GET /api/ota` | Published bundles and the latest report of every gateway |
| `GET /api/ota/{gw}/manifest` | Newest signed bundle for a gateway (agents poll this) |
| `POST /api/ota/{gw}/status` | An agent's report on applying a bundle |
| `GET /api/ota/files/{version}/{file}` | A file of a bundle (probe objects) |
| `GET /metrics` | Prometheus metrics, see [Monitoring with Prometheus](prometheus.md) |
| `GET /` | The web UI |

## Ingest

### `GET /ingest` (WebSocket)

Agents send each batch as one binary frame in the [wire format](event-record.md#batches-on-the-wire). The store answers every batch with a text frame:

```json
{"ack": 48359, "duplicate": false}
```

Acknowledgements are cumulative: `ack` is the highest batch id applied durably, so an agent may forget every batch up to it. `duplicate` is true when the batch had already been applied (a retransmission). A batch the store cannot apply is answered with `{"error": "..."}` and the connection stays open: a bad or missing signature when the store has `--tokens`, a batch that does not decode, or a batch whose predecessor has not arrived (it is kept and applied as soon as the predecessor arrives; the agent resends from its last acknowledged batch).

### `POST /api/ingest`

The same, one batch per request body (`application/octet-stream`). Answers `200` with the acknowledgement JSON above, `401` for a bad or missing signature or an unknown gateway, `400` for a batch that does not decode, and `409` when the batch's predecessor has not arrived yet (the batch is kept and applied once the predecessor arrives).

## Gateways and the twin

### `GET /api/gateways`

```json
[
  {
    "id": "00c0ffee00000002",
    "events": 4005665,
    "first_index": 1572864,
    "pending": 152,
    "first": {"epoch": 2, "timestamp_ns": 1577495811981, "seq_id": 654720},
    "last":  {"epoch": 5, "timestamp_ns": 2830580797372, "seq_id": 792131},
    "snapshots": 245,
    "meta": {
      "gateway_id": 54324593195745282, "last_batch_id": 48359, "epoch": 5,
      "mono_to_wall_ns": 1797380872795253350, "kernel_lost": 0, "shed": 0,
      "batches": 48359, "duplicate_batches": 13, "out_of_order_batches": 0, "late_events": 0
    },
    "disk": {
      "total_bytes": 36698220, "log_bytes": 31900765, "snapshot_bytes": 901386,
      "other_bytes": 3896069, "budget_bytes": 1073741824, "segments": 10,
      "packed_segments": 9, "bytes_per_event": 13.11,
      "first_key": {"epoch": 2, "timestamp_ns": 1577495811981, "seq_id": 654720}
    },
    "retention": {
      "base": 1572864, "dropped_segments": 6, "dropped_events": 1572864,
      "dropped_bytes": 16646995, "dropped_alerts": 19, "packed_segments": 15,
      "packed_saved_bytes": 368495792, "last_drop_wall_ns": 1797382197813661925
    }
  }
]
```

`events` is one past the newest index, so the gateway currently stores `events - first_index` events. `pending` counts events still in the reorder window. `mono_to_wall_ns` converts the gateway's kernel time to wall-clock time. `disk.budget_bytes` is null without `--retain-bytes`.

### `GET /api/fleet`

One object per gateway:

| Field | Meaning |
|---|---|
| `health`, `issues` | `ok`, `degraded` (data is being lost), `stale` (nothing for 10 s) or `offline` (nothing for 60 s), and why |
| `arch` | The gateway's CPU architecture, reported by the agent |
| `events`, `events_per_s`, `rate_history` | Events stored, the rate over the last 10 s, events per second over the last 60 s |
| `last_seen_s`, `epoch` | Seconds since the last batch; the current probe load epoch |
| `kernel_lost`, `shed`, `wal_dropped`, `late_events`, `duplicate_batches`, `out_of_order_batches`, `unexplained_gaps` | Loss and delivery counters |
| `drops` | Per interface: total kernel drops, the most frequent reason and its count, the usual drop rate learned by the anomaly detector |
| `active` | What the twin flags right now, such as `EngineData.CoolantTemp out of range` or `CAN 0x1A0 flooding` |
| `alerts_total`, `last_alert` | Alerts under the production rules and the newest one |
| `disk_bytes`, `disk_budget_bytes`, `first_index`, `dropped_events` | Disk use and retention |
| `ota` | The gateway's latest over-the-air report, or null |

### `GET /api/gateways/{gw}/state`

Query: `index=N` (the state after the events before index `N`, that is with event `N-1` applied), or `epoch=E&t=NS` (the state at kernel time `NS` of epoch `E`). Without either, the live head.

```json
{
  "seek": {"snapshot": 2999200, "replayed": 800, "index": 3000000},
  "seek_ms": 1.59,
  "len": 4373240,
  "first_index": 1572864,
  "mono_to_wall_ns": 1797380872795253352,
  "state": { "applied": 3000000, "epoch": 3, "arch": 1, "can": {}, "signals": {}, "drops": {}, "processes": {}, "sockets": {}, "derived": {} }
}
```

`seek` says how the state was rebuilt: from which snapshot and how many events were replayed after it. `state` is the full twin state (`TwinState` in the [Rust API](rustdoc.md)), abbreviated here.

### `GET /api/gateways/{gw}/timeline`

Returns `len`, `first_index`, `first` and `last` keys, the gateway's `arch`, and:

- `points`: one per snapshot plus the head, with cumulative `can_frames`, `skb_drops`, `syscall_alerts` and `alerts_total`, so a client can draw activity without scanning the log.
- `alerts`: the recent alerts held in the head state.
- `marks`, `marks_total`: every alert raised over the stored log (the newest 2,000), each with the index of the event that raised it and its `onset`.

### `GET /api/gateways/{gw}/events`

Query: `from=N` (required), `limit=M` (default 50, at most 1,000).

```json
[
  {"index": 3000000, "epoch": 3, "timestamp_ns": 1822096786494, "seq_id": 10810,
   "kind": 1, "flags": 0, "ifindex": 3, "pid": 0, "code": 291, "data": "43397c0010030000"}
]
```

`data` is the event's payload in hex (`payload_len` bytes). Syscall alerts also carry `syscall` (the name, when the gateway's architecture is known) and, for denied `connect()` calls, `dest`. See [the event record](event-record.md) for what `kind`, `flags` and `code` mean.

### `GET /api/gateways/{gw}/explain`

Query: `index=N` (required, the index of the event that raised the alert, as in `marks`), `tag=` (the alert's tag; the first alert at that index when absent), `lookback_ms=` (how far before the origin to look for context, default 10,000).

```json
{
  "alert":   {"index": 1037398, "kind": {"CanRate": {"can_key": 291, "frames": 800, "expected": 399.7, "window_ns": 1000000000, "high": true}},
              "key": {"epoch": 4, "timestamp_ns": 2615713653577, "seq_id": 48846},
              "onset": {"index": 1036453, "timestamp_ns": 2615240054985}},
  "entity":  "CAN 0x123",
  "origin":  {"index": 1036366, "timestamp_ns": 2615197021943},
  "origin_alert": {"index": 1036366, "kind": {"SignalAnomaly": {"signal": "EngineData.EngineSpeed", "value": 7900.0, "mean": 3029.6, "std": 564.6}}},
  "chain":   ["<the linked alerts, by onset, this one included>"],
  "context": ["<alerts on other subjects that began shortly before>"],
  "lookback_ns": 10000000000,
  "lead_ns": 516631634
}
```

`origin` is where to look first: the earliest onset in the chain of alerts linked to this one. `lead_ns` is how long before the alert that was. `chain` holds the linked alerts, this one included, ordered by onset, and `context` the alerts on other subjects that began shortly before. Returns `404` when no alert was raised at that index. See [Root-cause hints](root-cause.md).

### `POST /api/gateways/{gw}/counterfactual`

```json
{"from": 1000000, "to": 1100000, "warmup": 20000, "rules": { "...": "a full rules document, as GET /api/rules returns" }}
```

Replays events `[from, to)` under the production rules and under `rules`, starting both runs `warmup` events earlier so that windowed detectors can fill. Returns:

| Field | Meaning |
|---|---|
| `range` | The compared range, after clamping to the stored log |
| `start_snapshot` | The snapshot both runs started from |
| `baseline_alerts`, `candidate_alerts` | Alerts of each run in the range |
| `only_baseline`, `only_candidate` | Alerts raised by one run and not the other |
| `baseline_digest`, `candidate_digest` | 64-bit digests of both final states, for checking determinism |

### Other read endpoints

- `GET /api/syscalls/{arch}`: `{"0": "read", "1": "write", ...}` for `x86_64` or `aarch64`.
- `GET /api/rules`: the production rules document (`--rules`, or the built-in sample).
- `GET /api/metrics`: twin sync latency, agent send to store apply, as p50, p99 and max over the last 8,192 batches.

## Notifications

### `GET /api/notify`

```json
{"sinks": [{"name": "demo-webhook", "kind": "webhook", "sent": 22, "failed": 0,
            "retries": 4, "rate_limited": 0, "queue_full": 0,
            "pending": 3, "oldest_pending_secs": 41,
            "last_error": "HTTP 503 from alert-sink: Service Unavailable"}],
 "folded": 0, "dropped": 0}
```

`pending` notifications wait in the sink's outbox and are retried; `failed` counts those given up (see [When a sink is down](alerting.md#when-a-sink-is-down)).

`404` when the store runs without `--alerts`.

### `POST /api/notify/test`

Sends the newest alert of any gateway (or a made-up one when there is none yet) to every sink, marked `"test": true`. Returns `{"queued_for_sinks": N}`. The notification format is described in [Alert notifications](alerting.md#what-a-notification-contains).

## Over-the-air updates

These routes return `404` when the store runs without `--ota-dir`.

### `GET /api/ota`

```json
{
  "bundles": [
    {"version": 1, "notes": "demo rules", "created_wall_ns": 1797383444988247087,
     "gateways": [], "has_rules": true, "probe_archs": [], "key_id": "3d786e453a5dd30e"},
    {"version": 2, "notes": "probes", "created_wall_ns": 1797383456507504808,
     "gateways": [], "has_rules": false, "probe_archs": ["x86_64"], "key_id": "3d786e453a5dd30e"}
  ],
  "gateways": {
    "00c0ffee00000002": {"gateway": "00c0ffee00000002", "version": 2, "state": "applied",
      "detail": "probes switched (simulated), epoch 5", "epoch": 5, "running_version": 2,
      "wall_ns": 1797383458016840192}
  }
}
```

An empty `gateways` list in a bundle means it is meant for every gateway.

### `GET /api/ota/{gw}/manifest`

The newest bundle meant for this gateway, as a signed manifest (`204 No Content` when there is none):

```json
{"manifest": "<the manifest as JSON text>", "signature": "<Ed25519 signature, hex>", "key_id": "3d786e453a5dd30e"}
```

The manifest is kept as the exact text that was signed; agents verify the signature over it before parsing it. Its fields are described in [Over-the-air updates](ota.md#bundles-and-manifests).

### `POST /api/ota/{gw}/status`

Body: an `OtaReport`, `{"gateway", "version", "state", "detail", "epoch", "running_version", "wall_ns"}`, where `state` is `applied`, `failed`, `rolled_back` or `rejected`. When the store has `--tokens`, the request must carry `X-Edge-Signature: sha256=<hex HMAC-SHA256 of the body>` keyed with the gateway's token; otherwise it is refused with `401`. Answers `204`.

### `GET /api/ota/files/{version}/{file}`

A file of a published bundle, such as `edge-probes.aarch64`. Agents check its SHA-256 against the signed manifest before using it.
