# Fleet view

The **Fleet** tab of the UI (`/#fleet`, data from `GET /api/fleet`) shows one card per gateway, refreshed every second:

- **Health.** `offline` when nothing arrived for 60 s, `stale` after 10 s, `degraded` when the gateway is losing data (kernel ring-buffer losses, load shedding, WAL overflow or unexplained sequence gaps in the current run), otherwise `ok`, with the reasons spelled out.
- **Rate.** Events per second over the last 10 s and a 60 s sparkline.
- **Counters.** Events stored, kernel losses, shed events, WAL drops, unexplained sequence gaps, late events, duplicate batches and total alerts.
- **Kernel drops** per interface with the most frequent drop reason and the usual drop rate learned by the anomaly detector.
- **Active now**: what the twin currently flags (signals out of range or anomalous, CAN ids silent, flooding or quiet, drop bursts), and the last alert.
- **Disk.** Bytes on disk against the gateway's budget, and how many of its oldest events retention has retired (see [Retention and compaction](retention.md)).
- **Over-the-air update.** The bundle version the gateway runs and the state of its latest update: applied, failed, rolled back or rejected (see [Over-the-air updates](ota.md)).

Clicking a card opens that gateway's twin. The event counts, losses, alert totals and freshness are also exported to [Prometheus](prometheus.md), and alerts can be pushed to Slack, webhooks or email ([Alert notifications](alerting.md)).

![Fleet view](screenshots/13-fleet-disk-and-ota.png)
