# Alert notifications

The store can send every alert the production rules raise on live data to Slack, to any HTTP endpoint, or by email. Each notification says what happened in plain words, carries the [root-cause hint](root-cause.md) (where the episode probably began and which alerts are linked), and links straight to that moment in the twin UI.

Source: `crates/edge-store/src/notify.rs`. Configured with `edge-store --alerts /etc/edge-twin/alerts.toml`.

## Configuration

A TOML file with a few global settings and one `[[sink]]` table per destination. `${NAME}` anywhere in a string is replaced by the environment variable `NAME`, so secrets can stay out of the file (with systemd, put them in an `EnvironmentFile=`). The store checks the file at start-up and refuses to start with a clear message if a sink is incomplete or a variable is unset.

```toml
{{#include ../../../deploy/alerts.example.toml}}
```

| Global setting | Default | Meaning |
|---|---|---|
| `public_url` | none | Base URL of the store's web UI; notifications link to `<public_url>/#twin/<gateway>/<index>/<tag>` |
| `repeat_after_secs` | 300 | The same alert raised again within this time is not sent again; it is counted and mentioned in its next notification |

| Sink setting | Applies to | Meaning |
|---|---|---|
| `name` | all | Shown in `/api/notify`, metrics and logs |
| `kind` | all | `slack`, `webhook` or `email` |
| `url` | slack, webhook | Slack incoming-webhook URL, or any `http://` or `https://` endpoint |
| `secret` | webhook | Sign each body with HMAC-SHA256: `X-Edge-Twin-Signature: sha256=<hex>` |
| `headers` | webhook | Extra HTTP headers |
| `smtp`, `tls`, `username`, `password`, `from`, `to` | email | SMTP relay `host:port`; `starttls` (587), `tls` (465) or `none` (25, local relays only) |
| `tags`, `exclude_tags` | all | Only these alert tags, or all but these |
| `gateways` | all | Only these gateway ids |
| `max_per_minute` | all | Rate limit, default 20; a token bucket refilled continuously |
| `retry_delay_ms` | all | First retry delay, default 2,000; a failed delivery is tried 3 times with the delay growing fourfold |

Alert tags: `syscall`, `connect_denied`, `drop_burst`, `drop_spike`, `signal_out_of_range`, `signal_anomaly`, `can_timeout`, `can_rate`, `sequence_gap`, `kernel_loss`.

## How alerts flow

1. After each applied batch (and on an idle timer, so the last alerts of a quiet gateway are not held back), the store takes the alerts the head raised since the last time and builds a notification for each, with the root-cause hint computed over the gateway's alert index.
2. A fan-out task folds repeats: an alert with the same gateway, tag and subject (one signal, one CAN id, one process) as one sent less than `repeat_after_secs` ago is counted instead of sent. The next notification for it says how many times it was raised in between.
3. Each sink has its own queue (256 notifications), rate limit and retry loop, so a slow mail server never delays Slack. A full queue or an exhausted rate limit drops the notification and counts it.

Alerts re-raised while the store replays the tail of its log after a restart are not sent again, and nothing is sent for alerts raised by counterfactual replays.

## What a notification contains

**Webhook.** A JSON `POST`, signed when the sink has a `secret`:

```json
{
  "gateway": "00c0ffee00000003",
  "tag": "can_rate",
  "title": "CAN id flooding",
  "detail": "0x123: 800 frames in 1.0 s, usually 400",
  "entity": "CAN 0x123",
  "event_wall_ns": 1797383488508906928,
  "alert": {
    "key": {"epoch": 4, "timestamp_ns": 2615713653577, "seq_id": 48846},
    "index": 1037398,
    "kind": {"CanRate": {"can_key": 291, "frames": 800, "expected": 399.72, "window_ns": 1000000000, "high": true}},
    "onset": {"index": 1036453, "timestamp_ns": 2615240054985}
  },
  "root_cause": {
    "index": 1036366,
    "timestamp_ns": 2615197021943,
    "lead_ms": 516.63,
    "summary": "EngineData.EngineSpeed first moved away from its usual values",
    "origin_title": "Signal anomaly",
    "linked": ["Signal anomaly", "Signal out of range", "CAN id flooding"]
  },
  "url": "http://localhost:7070/#twin/00c0ffee00000003/1037398/can_rate",
  "repeats": 0
}
```

To check the signature, compute HMAC-SHA256 over the raw body with the shared secret and compare it in constant time with the header, as `deploy/demo/alert_sink.py` does:

```python
want = "sha256=" + hmac.new(SECRET, body, hashlib.sha256).hexdigest()
ok = hmac.compare_digest(want, request.headers["X-Edge-Twin-Signature"])
```

**Slack.** A message with the title and gateway in bold, the detail, the event and its time, the root-cause line ("Probably began 0.5 s earlier at event #1036366: EngineData.EngineSpeed first moved away from its usual values."), the linked alerts and an "Open in the twin" link.

**Email.** Plain text, subject `[edge-twin] <title> on <gateway>: <subject>`, with the same lines and the link.

## Testing and monitoring

- `curl -X POST http://<store>:7070/api/notify/test` sends the newest alert of any gateway (or a made-up one) to every sink, marked as a test and never folded.
- `GET /api/notify` lists each sink with its counters (sent, failed, rate limited, queue full) and its last error.
- Prometheus: `edge_store_notifications_total{sink, result}` and `edge_store_notifications_folded_total`.
- The Docker demo routes every alert to `alert-sink`, which verifies the signature and prints each alert with its root-cause hint: `docker compose logs -f alert-sink`. CI checks that signed notifications arrive there.
