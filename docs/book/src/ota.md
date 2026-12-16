# Over-the-air updates

Detection rules change more often than firmware, and a fleet of gateways in vehicles or cabinets cannot be reflashed every time an allowlist changes. Over-the-air bundles update a gateway's syscall policies, `connect()` allowlist and critical CAN ids in place, and can replace the compiled eBPF probes themselves, without a reboot, a reflash or a restart of the agent.

Source: `crates/edge-common/src/ota.rs` (manifest format, signatures), `crates/edge-store/src/ota.rs` and `src/bin/edge-ota.rs` (serving and publishing), `crates/edge-agent/src/ota.rs` and `main.rs` (applying).

## Security model

Bundles are signed offline with an Ed25519 key that never goes near the store. Agents pin the public key in their configuration. The store only serves what was published into its `--ota-dir`; it cannot create, change or sign a bundle. So an attacker who controls the store, or the network, cannot push probes or rules to a gateway: an agent applies a bundle only if

1. the signature over the manifest verifies against the pinned key,
2. its version is higher than the one the gateway runs (agents never go back, so an old bundle cannot be replayed),
3. it is meant for this gateway (an empty gateway list means every gateway),
4. every file it downloads matches the size and SHA-256 in the signed manifest, and a probe object is an eBPF ELF file (`EM_BPF`).

Agents report every attempt back to the store, signed with their uplink token like their batches, so a forged report is refused (`401`) when the store has `--tokens`.

## Setting it up

```sh
# Once, on an offline machine: ota.key stays there, ota.pub goes to every agent
edge-ota keygen --out ota

# Store: serve bundles from a directory
edge-store --data /var/lib/edge-store --ota-dir /var/lib/edge-store/ota ...
```

```toml
# /etc/edge-agent/agent.toml
[ota]
public_key = "<hex from ota.pub>"            # or public_key_file = "/etc/edge-agent/ota.pub"
# url = "https://twin.example.internal:7070" # default: derived from a ws:// or wss:// store_url; needed with MQTT-SN
poll_secs = 60
dir = "/var/lib/edge-agent/ota"
health_secs = 15
```

Without a public key, OTA is off on that agent.

## Publishing a bundle

```sh
# New rules for every gateway
edge-ota publish --key ota.key --dir /var/lib/edge-store/ota \
    --rules rules.toml --notes "allow epoll_pwait for can-bridge"

# New probes for both architectures, only for two gateways
edge-ota publish --key ota.key --dir /var/lib/edge-store/ota \
    --probes x86_64=probes-x86_64.o --probes aarch64=probes-aarch64.o \
    --gateway 00c0ffee00000002 --gateway 00c0ffee00000003 --notes "probes 0.3"

# What is published, with signatures checked
edge-ota list --dir /var/lib/edge-store/ota --public-key ota.pub
```

`publish` checks every probe object before signing it, writes the bundle to `<dir>/<version>/` (manifest plus files) and picks the next version unless `--version` is given. If the key is kept on another machine, publish into a local directory and copy the new version directory to the store; the store picks it up on the next request.

A rules file uses the same syntax as `agent.toml`, and replaces the gateway's rules as a whole:

```toml
{{#include ../../../deploy/demo/ota-rules.toml}}
```

## Bundles and manifests

A manifest is JSON, signed as the exact text that is served:

| Field | Meaning |
|---|---|
| `format` | 1 |
| `version` | Strictly increasing across the fleet |
| `created_wall_ns`, `notes` | When and why |
| `gateways` | Gateway ids this bundle is for; every gateway if empty |
| `rules` | Optional: `policies`, `connect_allow`, `critical_can_ids` |
| `probes` | Optional: one entry per architecture with `arch`, `file`, `sha256` and `size` |

The store serves it as `{"manifest": "<text>", "signature": "<hex>", "key_id": "<first 8 bytes of the key's SHA-256, hex>"}` at `GET /api/ota/{gw}/manifest`, and the files at `GET /api/ota/files/{version}/{file}`.

## How an agent applies a bundle

Every `poll_secs`, the agent asks the store for the newest bundle meant for it. If there is one it has not seen, it verifies the bundle as described above and downloads the probe object for its own architecture, if the bundle has one. Then:

- **Rules only.** The new policies, allowlists and critical CAN ids are written into the running probes' maps (`POLICY`, `CONNECT_ALLOW`, `CONNECT_ALLOW6`): new and changed entries are inserted first, then the ones that are gone are removed, so there is no moment with an empty allowlist. The load shedder's critical ids change at the same time. No probe is reloaded and the epoch does not change.
- **Probes.** The new object is loaded and attached next to the running probes (make before break). The agent drains the old ring buffer, detaches the old probes and starts a new epoch, because the new probes' sequence counter starts again from zero. If events were flowing before the switch, the new probes must deliver events within `health_secs`; otherwise the previous probes are loaded again (another new epoch) and the bundle is reported as rolled back. A probe object that does not load or does not pass the verifier is reported as failed and the running probes stay.

Applied bundles are recorded in `<dir>/state.json` together with the downloaded probe object, so a restarted agent comes back with the rules and probes it last applied rather than the ones in its configuration file. A bundle that failed or was rolled back is not tried again; publish a newer version instead.

## Watching a rollout

- `GET /api/ota` lists the published bundles and the latest report of every gateway: version, state (`applied`, `failed`, `rolled_back`, `rejected`), detail, epoch and the version it runs.
- The fleet view shows each gateway's over-the-air state on its card.
- A probe switch shows up in the twin as an epoch change; the agent's report carries the new epoch.

## What is tested

- `crates/edge-agent/tests/ota.rs` runs a store and an agent: a rules bundle is applied, a probe bundle is applied (in simulation mode), a bundle for another gateway is ignored, a bundle signed with another key is rejected, a bundle whose file was changed after signing is rejected, and an unsigned report is refused.
- `scripts/kernel-ota-test.sh`, run in CI on a real kernel: a rules bundle removes a syscall policy and the corresponding alerts stop without a reload; a probe bundle switches the probes (the epoch advances and events keep flowing); a broken probe object is reported as failed and the running probes keep working.
- The Docker job in CI publishes a rules bundle and then a probe bundle and checks that every gateway reports both as applied.
