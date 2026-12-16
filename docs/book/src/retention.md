# Retention and compaction

A gateway streaming 3,000 CAN frames a second produces about 260 million events a day. The store keeps them in a segmented log, packs sealed segments with LZ4 to roughly a tenth of their size, and, when given a budget, removes the oldest segments so that each gateway stays within its share of the disk. The twin state at the new first event is kept, so everything that is still stored can be shown and replayed exactly as before.

Source: `crates/edge-store/src/log.rs`, `partition.rs`, `snapshots.rs`.

## Segments

Each gateway's log is a directory of segment files named after the global index of their first event:

- `<first index>.seg`: a plain segment. Records are 104 bytes (epoch, event, CRC32) at fixed offsets. Only the newest segment is appended to.
- `<first index>.lz`: a packed segment. A sealed segment is rewritten once as independent blocks of 4,096 events, byte-shuffled (byte `k` of every record stored together, so the slowly changing timestamps, sequence ids and CAN ids compress well) and LZ4-compressed, with a footer that holds each block's offset, CRC and first key. A seek decompresses one block; a binary search by key touches only the footer and one block.

A segment is sealed after `--segment-events` events (262,144 by default, about 27 MB plain). Indices are global and never change, also after retention removed everything before them.

## Packing

Every `--maintain-secs` (10 s) the store packs sealed segments in the background, without holding the gateway's lock: sealed segments never change, so packing reads the plain file, writes `<first>.lz.tmp`, and only the final swap (rename, then delete the plain file) takes the lock. A crash mid-way leaves either the plain segment or the packed one, never neither; leftovers are cleaned up on the next start. `--no-pack` keeps segments plain.

Measured on the simulator's traffic (1M events, 500 random seeks with a cold cursor each time):

| Log | Size per event | Seek p50 | Seek p99 | Max |
|---|---|---|---|---|
| Plain segments | 104 bytes | 2.75 ms | 5.89 ms | 7.37 ms |
| Packed segments | about 9 bytes (29.5 bytes overall with the live segment) | 4.38 ms | 9.14 ms | 10.40 ms |

Packing a 262,144-event segment takes about 120 ms on one core. On a demo gateway with 2.4 million stored events, nine of ten segments packed, the log takes 13 bytes per event.

## Retention

Two limits, both off by default:

- `--retain-bytes 2G`: the disk budget of each gateway, counting its log segments, snapshots, alert index, late events and journal.
- `--retain-for 30d`: remove segments whose newest event was written longer ago than this.

After packing, the maintenance task removes whole segments from the front of each log while the gateway is over budget or the segment is too old. The live segment is never removed. Removing segments is a compaction:

1. The twin state at the first event that stays (the new base) is written as a snapshot, unless one already exists there.
2. The new base is recorded in `retention.json`, durably, before anything is deleted.
3. The segments before the base are deleted, then the snapshots, the alerts in `alerts.jsonl` and the late events that belong to them.
4. Cursors that pointed before the base are reset.

If the store stops between steps, the next start finishes the job from `retention.json`: segments, snapshots and alerts below the recorded base are removed. A test records a new base, stops before anything is deleted, reopens the log and checks that the job is finished.

Because the snapshot at the base holds the complete twin state (signals, counters, learned baselines, detector windows), the state at every remaining event, and every alert raised after the base, is identical to what it was before retention ran. Seeks, the timeline and the events API simply start at the base; requests for earlier indices are clamped to it. A counterfactual replay that starts at the base begins with cold detectors, as it would from any snapshot.

If the budget is smaller than the newest segment, the store keeps the live segment and logs a warning: use a larger budget or smaller segments.

## Seeing it

- `GET /api/gateways` reports `first_index` and, per gateway, `disk` (bytes by kind, the budget, segments, packed segments, bytes per event) and `retention` (base, segments, events, bytes and alerts removed, bytes saved by packing, when it last ran). See the [HTTP API](api.md#get-apigateways).
- The fleet view shows "disk X of Y" and how many of the oldest events were retired; the twin's timeline starts at the oldest kept event.
- Prometheus: `edge_gateway_disk_bytes`, `edge_gateway_disk_budget_bytes`, `edge_gateway_log_bytes`, `edge_gateway_first_retained_index`, `edge_gateway_retention_dropped_events_total` and `edge_gateway_packed_saved_bytes_total`.

## Upgrading

A store written by an older version has one `events.log` file per gateway. On first start it is split into segments of `--segment-events` in a scratch directory that is renamed into place when complete, so an interrupted migration starts over cleanly. The sealed segments are then packed by the maintenance task.
