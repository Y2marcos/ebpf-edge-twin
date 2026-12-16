# Monitoring with Prometheus

`GET /metrics` on the store exposes the store's ingest counters and, for every gateway, the size of its log, the losses its agent reports, alert totals, disk use and retention. Every per-gateway metric has a `gateway` label with the 16-digit id.

When the store runs with `--auth`, give Prometheus a viewer token (`edge-auth token prometheus`):

```yaml
scrape_configs:
  - job_name: edge-store
    scheme: https
    authorization:
      credentials_file: /etc/prometheus/edge-store.token
    static_configs:
      - targets: ["twin.example.internal:7070"]
```

## Store

| Metric | Type | Meaning |
|---|---|---|
| `edge_store_batches_total` | counter | Batches applied or acknowledged as retransmissions |
| `edge_store_rejected_batches_total{reason}` | counter | Batches refused: `auth` (bad or missing signature, unknown gateway) or `decode` (corrupt) |
| `edge_store_out_of_order_batches_total` | counter | Batches held until their predecessor arrived |
| `edge_store_ingest_bytes_total` | counter | Bytes received from agents |
| `edge_store_sync_latency_seconds{quantile}` | gauge | Agent send to store apply latency over the last 8,192 batches (`0.5`, `0.99`, `1`) |
| `edge_store_notifications_total{sink, kind, result}` | counter | Alert notifications by sink and result (`sent`, `failed` meaning given up, `rate_limited`, `queue_full`) |
| `edge_store_notifications_pending{sink, kind}` | gauge | Notifications waiting in the sink's outbox |
| `edge_store_notifications_oldest_pending_seconds{sink, kind}` | gauge | Age of the oldest waiting notification (0 if none) |
| `edge_store_notification_retries_total{sink, kind}` | counter | Failed delivery attempts (the notification is tried again) |
| `edge_store_notifications_folded_total` | counter | Repeats of an alert folded into its next notification |

## Per gateway

| Metric | Type | Meaning |
|---|---|---|
| `edge_gateway_events_total` | counter | Events committed to the gateway's log |
| `edge_gateway_batches_total` | counter | Batches applied |
| `edge_gateway_duplicate_batches_total`, `edge_gateway_out_of_order_batches_total` | counter | Retransmissions ignored; batches deferred until their predecessor arrived |
| `edge_gateway_reorder_pending` | gauge | Events waiting in the reorder window |
| `edge_gateway_late_events_total` | counter | Events that arrived after the reorder window passed them |
| `edge_gateway_kernel_lost_events`, `edge_gateway_shed_events` | gauge | Ring-buffer reserve failures and events shed or dropped from the WAL at the edge, this epoch |
| `edge_gateway_epoch` | gauge | Probe load epoch |
| `edge_gateway_can_frames_total`, `edge_gateway_skb_drops_total`, `edge_gateway_syscall_alerts_total` | counter | Events in the log by kind |
| `edge_gateway_alerts_total` | counter | Twin alerts raised under the production rules |
| `edge_gateway_snapshots` | gauge | Twin snapshots on disk |
| `edge_gateway_last_event_timestamp_seconds` | gauge | Wall-clock time of the newest committed event |
| `edge_gateway_disk_bytes`, `edge_gateway_log_bytes` | gauge | Bytes on disk in total (log, snapshots, alerts, late events) and of the log segments |
| `edge_gateway_disk_budget_bytes` | gauge | The per-gateway budget (`NaN` when unlimited) |
| `edge_gateway_first_retained_index` | gauge | First event index still stored |
| `edge_gateway_retention_dropped_events_total` | counter | Events removed by retention |
| `edge_gateway_packed_saved_bytes_total` | counter | Bytes saved by packing sealed segments |

## Useful alert rules

```yaml
groups:
  - name: edge-twin
    rules:
      - alert: GatewaySilent
        expr: time() - edge_gateway_last_event_timestamp_seconds > 60
      - alert: GatewayLosingEvents
        expr: increase(edge_gateway_kernel_lost_events[5m]) > 0
      - alert: GatewayShedding
        expr: increase(edge_gateway_shed_events[5m]) > 0
      - alert: StoreRejectingBatches
        expr: increase(edge_store_rejected_batches_total[5m]) > 0
      - alert: NotificationsBacklog
        expr: edge_store_notifications_oldest_pending_seconds > 900
      - alert: NotificationsGivenUp
        expr: increase(edge_store_notifications_total{result="failed"}[15m]) > 0
```

`GatewayLosingEvents` means the ring buffer is too small for the load. With a disk budget, `edge_gateway_disk_bytes` sits close to the budget by design; `edge_gateway_retention_dropped_events_total` shows how fast history is being retired. Twin alerts themselves are better routed through the store's own [notifications](alerting.md), which carry the root-cause hint.
