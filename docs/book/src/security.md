# Security

## Tokens and signed batches

The store's `--tokens` file lists one `<gateway id> <token>` per line (generate tokens with `openssl rand -hex 32`). The agent has the same token in `uplink.token` or `uplink.token_file`, and appends an HMAC-SHA256 over every batch, keyed with it. With a tokens file the store accepts a batch only if its gateway is listed and the signature matches that gateway's token, compared in constant time. So an unknown client cannot write at all, and a gateway can only write its own stream. Replayed batches are harmless: batch ids are strictly increasing, so a replay is acknowledged and ignored. Signing works the same on every transport, including MQTT-SN over plain UDP.

## TLS

`edge-store --tls-cert cert.pem --tls-key key.pem` serves the UI, the API and agent ingest over HTTPS and WSS (rustls with the aws-lc-rs provider, which includes the post-quantum hybrid key exchange). Agents use `wss://` URLs; for a private CA or a self-signed store certificate set `uplink.ca_file`, otherwise the Web PKI roots built into the agent are used.

```toml
# /etc/edge-agent/agent.toml
store_url = "wss://twin.example.internal:7070/ingest"

[uplink]
token_file = "/etc/edge-agent/token"
ca_file = "/etc/edge-agent/store-ca.pem"
```

```sh
edge-store --data /var/lib/edge-store --tokens /etc/edge-store/tokens \
    --tls-cert /etc/edge-store/cert.pem --tls-key /etc/edge-store/key.pem \
    --mqttsn-listen 0.0.0.0:1884
```

MQTT-SN traffic is authenticated and tamper-proof through the signatures, but not encrypted. Use `wss://` where confidentiality matters.

## Over-the-air updates

Rule and probe bundles are signed offline with an Ed25519 key that never goes near the store, and every agent pins the public key. The store only serves bundles; a compromised store or network cannot make an agent load probes or rules that were not signed with that key, cannot roll a gateway back to an older bundle, and cannot swap a probe object after signing (each file's SHA-256 is in the signed manifest). Agents sign their status reports with their uplink token. Details in [Over-the-air updates](ota.md#security-model).

Keep the signing key offline, for example on the machine that builds the probes, and copy published bundle directories to the store. The demo key in `deploy/demo/ota-demo.key` is public and must never be trusted by a real gateway.

## Notifications

Webhook notifications are signed with HMAC-SHA256 when the sink has a `secret` (`X-Edge-Twin-Signature: sha256=<hex>`), so the receiver can check they came from the store. Secrets in the alerts file can be read from the environment (`${NAME}`) so the file itself holds none. SMTP uses STARTTLS or implicit TLS unless `tls = "none"` is set for a local relay. See [Alert notifications](alerting.md).

## Threat model

The read API and the UI have no login of their own: anyone who can reach the store can read every gateway's data, run counterfactual replays and send test notifications. Run the store behind a reverse proxy with authentication, or on a network only operators can reach.

| Threat | Protection |
|---|---|
| A device that is not a gateway writes events | Per-gateway tokens: unsigned or wrongly signed batches are refused |
| One gateway writes into another's stream | The token is per gateway and the batch names the gateway it signs for |
| Replayed or duplicated batches | Batch ids are strictly increasing; replays are acknowledged and ignored |
| Eavesdropping on the uplink | `wss://` (rustls, with the post-quantum hybrid key exchange); MQTT-SN is not encrypted |
| A compromised store pushes malicious probes or rules | Bundles are verified against a public key pinned on each gateway |
| Rollback to an old, vulnerable bundle | Agents only apply versions newer than the one they run |
| Forged over-the-air status reports | Reports are signed with the gateway's token |
| Forged alert webhooks | HMAC signature on every webhook with a secret |
| Unauthorised reads of the UI and API | Not handled by the store: use a reverse proxy with authentication |

