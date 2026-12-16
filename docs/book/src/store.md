# Event store

Source: `crates/edge-store/src/`.

- **Log (`log.rs`).** An append-only, segmented log per gateway of fixed 104-byte records (epoch + event + CRC32). Events have global indices that never change: event `i` is in the segment whose first index is the largest one at or below `i`, and segments are named after their first index. The live segment is a plain file where record `i` sits at a fixed offset, so appends, random access and binary search by key need no separate index. A segment is sealed every 262,144 events (`--segment-events`) and is then packed with LZ4 in the background (see [Retention and compaction](retention.md)). A torn or corrupt tail is truncated on open; a single-file log written by an older version is split into segments on first start.
- **Ordering (`partition.rs`).** The total order is `(epoch, timestamp_ns, seq_id)`. Ring-buffer output is only roughly ordered by time across CPUs, so events wait in a reorder window (50 ms of kernel time by default) before they are committed. Events that arrive after their slot has been committed are kept in `late.log` and counted, never silently dropped.
- **Exactly once, in order, on any transport.** A batch whose id is at or below the last applied id is a retransmission: it is acknowledged and ignored. A batch whose predecessor (`prev_batch_id`) has not been applied yet overtook it on the network: it is held in memory, unacknowledged, and applied as soon as the predecessor arrives. Acknowledgements are cumulative. Accepted events are written to a journal before the acknowledgement, so a crash while events are still inside the reorder window loses nothing.
- **Snapshots (`snapshots.rs`).** A snapshot builder follows the log head and writes the full twin state every 10,000 events or 30 s of kernel time, whichever comes first (written atomically, checksummed). Because the policy uses event time, snapshot positions are themselves deterministic. Snapshots carry a format tag; after an upgrade that changes the twin's state, the store discards old snapshots and rebuilds them from the log at start-up.
- **Alert index.** Every alert the head raises is appended to `alerts.jsonl` next to the log, so the UI can mark the whole recording, not only the recent alerts held in the twin state. On start-up the alerts of the replayed log tail are raised again and the file is rewritten to match.
- **MQTT-SN endpoint (`mqttsn.rs`).** With `--mqttsn-listen` the store speaks MQTT-SN v1.2 itself (CONNECT, REGISTER, PUBLISH QoS 1, PINGREQ, DISCONNECT) for the topic `edge/<gateway id>/batches`, and sends PUBACK only once a batch is durably applied. Batches that arrive before their predecessor are answered with "rejected: congestion"; refused batches (bad signature) with "not supported". With `--mqttsn-dtls-listen` the same protocol runs inside DTLS 1.2 (see [Security](security.md#mqtt-sn-over-dtls)); each DTLS session gets its own task, and the listener only creates a session for a datagram that is a ClientHello.
- **Retention (`partition.rs`).** With a disk budget (`--retain-bytes`) or a maximum age (`--retain-for`), the oldest sealed segments are removed. Before any segment goes, the twin state at the new first event is written as a snapshot, so every event that is still stored can be shown exactly as before. Details in [Retention and compaction](retention.md).
- **Notifications (`notify.rs`).** Alerts raised on live data are handed to the notifier after each applied batch and sent to Slack, webhooks or email with their root-cause hint. Details in [Alert notifications](alerting.md).
- **Over-the-air bundles (`ota.rs`).** With `--ota-dir` the store serves signed rule and probe bundles to agents and records what each gateway reports back. Details in [Over-the-air updates](ota.md).

## Data directory

```text
<data>/
├── ota-status.json                 latest over-the-air report of every gateway
└── gw-<gateway id>/
    ├── meta.json                   last batch id, epoch, clock offset, loss counters
    ├── reorder.journal             accepted events still inside the reorder window
    ├── log/
    │   ├── 00000000000001572864.lz     sealed segment, LZ4-packed
    │   ├── ...
    │   └── 00000000000003932160.seg    live segment, plain records
    ├── snapshots/
    │   └── <first index>.snap      twin state after the events before that index
    ├── alerts.jsonl                every alert raised over the stored log
    ├── late.log                    events that arrived after their slot was committed
    └── retention.json              first stored index and what retention removed
```

Every file is written either append-only with checksummed records, or to a temporary file that is renamed into place, so a crash at any point leaves a consistent directory: an interrupted packing or retention run is finished or undone on the next start.

## API

The store's HTTP and WebSocket API, including agent ingest, is documented in the [HTTP API reference](api.md).
