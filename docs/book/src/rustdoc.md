# Rust API documentation

The rustdoc for every crate in the workspace is published with this book:

| Crate | What it contains |
|---|---|
| [`edge_common`](api/edge_common/index.html) | `TelemetryEvent` and its kinds and flags, map value types, the wire codec (`wire`), the MQTT-SN codec, synthetic traffic, over-the-air manifests and signatures (`ota`) |
| [`edge_twin`](api/edge_twin/index.html) | `Twin`, `TwinState`, `Rules`, `Alert` and `AlertKind`, the DBC decoder, `Replayer` and `counterfactual`, `explain` and `describe` |
| [`edge_store`](api/edge_store/index.html) | The segmented log, partitions and retention, snapshots, notifications, the over-the-air repository and the HTTP server |
| [`edge_agent`](api/edge_agent/index.html) | BTF parsing, the probe loader, load shedding, the WAL, uplinks, the simulator and the over-the-air client |

The probes in `probes/` are a `no_std` BPF binary and have no rustdoc of their own; their map and event types are in `edge_common`.

To build it locally:

```sh
cargo doc --no-deps --workspace --open
```

## Using the twin as a library

`edge-twin` has no I/O, so it can be embedded anywhere a log of `TelemetryEvent`s is available, for example to replay a recording in a test or a notebook:

```rust,ignore
use edge_twin::{describe, explain, Dbc, Rules, Twin, TwinState};

let dbc = Dbc::parse(&std::fs::read_to_string("deploy/twin/gateway.dbc")?)?;
let rules: Rules = serde_json::from_str(&std::fs::read_to_string("deploy/twin/rules.json")?)?;
let twin = Twin::new(dbc, rules);

// `events`: edge_common::wire::StoredEvent values in log order.
let mut state = TwinState::default();
let mut alerts = Vec::new();
for ev in &events {
    twin.apply_into(&mut state, ev, &mut alerts);
}
for (i, a) in alerts.iter().enumerate() {
    let (title, detail) = describe(a, state.arch);
    let hint = explain(&alerts, i, 10_000_000_000).expect("alert exists");
    println!("#{} {title}: {detail}; began at #{}", a.index, hint.origin.index);
}
println!("final state digest {:016x}", state.digest());
```

`Twin` holds only the DBC and the rules; the state is a separate value that can be cloned, serialised as a snapshot, or compared by digest. The same events always produce the same state and the same alerts.

The [edge-twin tests](https://github.com/Y2marcos/ebpf-edge-twin/blob/main/crates/edge-twin/tests/replay.rs) show complete examples, including seeking with snapshots and counterfactual replay.
