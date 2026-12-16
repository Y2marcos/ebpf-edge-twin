# Configuration

| Component | Configured by |
|---|---|
| Agent | A TOML file (`edge-agent -c /etc/edge-agent/agent.toml`), with a few command-line overrides |
| Store | Command-line flags (see [Command-line tools](cli.md)), plus files: tokens, TLS certificate and key, DBC, rules, alerts |
| Twin | A DBC file for signal decoding and a JSON rules document, both given to the store |
| Over-the-air bundles | `edge-ota publish` with a rules TOML and probe objects (see [Over-the-air updates](ota.md)) |

The samples below are included from `deploy/` in the repository, so they are always the ones that ship.

## Agent: `agent.toml`

```toml
{{#include ../../../deploy/agent.toml}}
```

Notes:

- `gateway_id` is 16 hex digits. It must match the store's tokens file when the store has one.
- `store_url` picks the transport: `ws://` or `wss://` (WebSocket, with TLS for `wss`), `mqttsn://host:port` (UDP) or `mqttsn+dtls://host:port` (UDP encrypted with DTLS 1.2, which needs `uplink.token` or `uplink.token_file`).
- Syscalls in `[[policies]]` can be names, resolved for the gateway's own architecture, or numbers. `connect_allow` takes IPv4 and IPv6 addresses.
- Over-the-air rule bundles replace `[[policies]]`, `connect_allow` and `critical_can_ids` as a whole. Once a bundle is applied, it wins over this file, also after a restart; the file's values come back only if the agent's `ota.dir` is cleared.
- `wal.dir` can point at tmpfs on boards whose flash should not take the write load; the WAL then survives agent restarts but not reboots.

Command-line overrides: `--store-url`, `--wal-dir`, `--gateway-id`, `--probes`, `--can`, plus `--simulate` and its options. See [Command-line tools](cli.md#edge-agent).

## Store

The store is configured with flags. A typical production command line:

```sh
edge-store --data /var/lib/edge-store --listen 0.0.0.0:7070 \
    --tokens /etc/edge-store/tokens \
    --tls-cert /etc/edge-store/cert.pem --tls-key /etc/edge-store/key.pem \
    --mqttsn-dtls-listen 0.0.0.0:1885 \
    --dbc /etc/edge-twin/gateway.dbc --rules /etc/edge-twin/rules.json \
    --retain-bytes 20G --retain-for 90d \
    --alerts /etc/edge-twin/alerts.toml \
    --auth /etc/edge-twin/auth.toml \
    --ota-dir /var/lib/edge-store/ota
```

The systemd unit in `deploy/systemd/edge-store.service`:

```ini
{{#include ../../../deploy/systemd/edge-store.service}}
```

### Tokens file

One `<gateway id> <token>` per line; `#` starts a comment. Generate tokens with `openssl rand -hex 32`. Without a tokens file the store accepts unsigned batches from anyone and logs a warning.

```text
00c0ffee00000002 4f6b0c...   # line, bay 2
00c0ffee00000003 9a1e77...
```

### Alerts file

See [Alert notifications](alerting.md) for the full reference and `deploy/alerts.example.toml` for a sample with Slack, a webhook and email.

### Users file

Users and API tokens for the web UI and the read API, made with `edge-auth`. See [Security](security.md#sign-in-for-the-ui-and-api) for roles and the sample in `deploy/auth.example.toml`. Without `--auth` the UI and API are open to anyone who can reach the store.

## Twin: DBC and rules

**DBC.** Standard CAN database syntax: `BO_` messages, `SG_` signals with Intel or Motorola byte order, signed values, factor and offset, ranges, units, multiplexed signals (`M`/`mN`) and `VAL_` value descriptions. Extended ids have bit 31 set, as in the DBC convention. The sample matches the simulator:

```text
{{#include ../../../deploy/twin/gateway.dbc}}
```

**Rules.** A JSON document. Every field has a default, so a partial document is fine. The sample:

```json
{{#include ../../../deploy/twin/rules.json}}
```

| Field | Meaning |
|---|---|
| `drop_burst` | Alert when an interface drops more than `max_drops` packets within `window_ns` |
| `use_dbc_ranges` | Treat the DBC's `[min|max]` of every signal as its limits |
| `signal_limits` | Explicit limits per `Message.Signal`, overriding the DBC range |
| `signal_hysteresis`, `signal_rearm_ns` | A flagged signal is re-armed only after it has been back inside its range, by this fraction of the range, for this long |
| `can_timeouts` | CAN key (decimal) to the longest allowed silence in ns |
| `ignore_syscalls` | Syscall numbers whose policy alerts are accepted |
| `seq_gap_threshold`, `kernel_loss_threshold` | How many unexplained missing sequence ids, or ring-buffer losses, raise an alert |
| `max_alerts` | Recent alerts kept in the twin state (the alert index keeps all of them) |
| `anomaly` | The learned-baseline detectors; see [Anomaly detection](anomaly.md) |

The production rules are what the live twin and notifications use. Candidate rules for a [counterfactual replay](twin.md) use the same format, and `GET /api/rules` returns the production ones as a starting point.
