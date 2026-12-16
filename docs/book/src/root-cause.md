# Root-cause hints

An alert fires when a limit is crossed, which is rarely when the trouble began. The coolant temperature crosses 110 degC well after it started climbing; a CAN id is flagged as flooding once a full second of traffic has doubled, although the first spoofed frame came long before; a drop burst is flagged at the drop that crossed the threshold, not at the first one. Root-cause hints answer the question an operator asks next: where did this start, and what else was going on?

Source: `crates/edge-twin/src/explain.rs`, the onsets in `engine.rs`.

## Onsets

Every alert carries the onset of its own episode: the log index and kernel time where the condition it reports began. The onsets are tracked by the twin's transition function, so they are as deterministic as everything else and survive snapshots and replays.

| Alert | Onset |
|---|---|
| Signal out of range, signal anomaly | The first sample of the excursion: more than `onset_z` (2) standard deviations from the signal's learned mean, usually long before any limit is crossed |
| CAN rate, flooding | The frame at which the id's count in the current bucket first ran clearly ahead of its usual pace |
| CAN rate, quiet | The last frame of the id before it went quiet |
| CAN timeout | The last frame before the silence |
| Drop burst, drop spike | The first drop of the run of closely spaced drops |
| Syscall, connect denied | The first security event of the same process in the current run |
| Sequence gap, kernel loss | The agent stats marker before the loss |

## Chains

Two alerts are related when they are about the same subject (the same signal, CAN id, interface, process or the capture pipeline), or when one is about a signal and the other about the CAN id that carries it and their episodes began within one second of each other (a flood of spoofed frames and the impossible values they carry).

To explain an alert, the twin grows a chain backwards from it: a related alert of the same epoch joins when it was raised no more than the lookback (10 s by default) before the earliest onset found so far. The earliest onset in the chain is the probable origin, and the alert whose episode began there is the origin alert. Alerts on other subjects whose episodes began within the lookback before the origin, or between the origin and the alert, are listed as context: they may be the real cause, or a coincidence, and the hint says so rather than guessing.

## What it finds in the scripted incident

`tests/replay.rs::root_cause_hints_point_at_where_each_story_began` replays the simulator's incident and checks each hint:

| Alert | Points at |
|---|---|
| Coolant temperature out of range (110 degC) | The first sample that left the usual band, within 0.5 s of the start of the fault and more than 1.5 s before the alert; the learned-baseline anomaly is in the same chain |
| `EngineData` CAN id flooding | The first spoofed frame, flagged by its impossible rpm (a signal anomaly) |
| Wheel-speed id silent | The last frame before the silence, within 2 ms |
| Drop burst | The first drop of the run, within 1 ms of the start of the burst |
| Denied `connect()` from `can-bridge` | The `execve` of the same process before it |

## Where the hints appear

- In the UI: click an alert to open its root-cause panel. It shows the alert, where the episode began and how long before the alert that was, the chain in onset order and the context, with a button that moves the cursor to the onset. The timeline brackets the stretch from onset to alert.
- In the API: `GET /api/gateways/{gw}/explain?index=N&tag=T` (see the [HTTP API](api.md#get-apigatewaysgwexplain)).
- In notifications: every Slack message, webhook and email includes the hint (see [Alert notifications](alerting.md)).
- In Rust: `edge_twin::explain(&alerts, target, lookback_ns)` returns an `Explanation`; `edge_twin::describe` and `edge_twin::onset_text` turn alerts and onsets into plain text.
