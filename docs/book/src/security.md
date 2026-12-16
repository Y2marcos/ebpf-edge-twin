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

## MQTT-SN over DTLS

Plain `mqttsn://` traffic is authenticated and tamper-proof through the batch signatures, but readable on the wire. `mqttsn+dtls://` runs the same MQTT-SN datagrams inside DTLS 1.2, so a lossy cellular link gets the same confidentiality as `wss://`:

```toml
# /etc/edge-agent/agent.toml
store_url = "mqttsn+dtls://twin.example.internal:1885"

[uplink]
token_file = "/etc/edge-agent/token"
```

```sh
edge-store --data /var/lib/edge-store --tokens /etc/edge-store/tokens \
    --mqttsn-dtls-listen 0.0.0.0:1885
```

- **Keys.** There is no certificate to manage: the handshake uses a pre-shared key. The PSK identity is the gateway id, and the key is HMAC-SHA256 of a fixed label under the gateway's token (`edge_common::mqttsn::dtls_psk`), so the token in the store's `--tokens` file and in the agent's configuration is all either side needs. A gateway that is not in the tokens file, or has another token, cannot finish a handshake.
- **Cipher.** `TLS_PSK_WITH_AES_128_GCM_SHA256` with the extended master secret, through [webrtc-dtls](https://crates.io/crates/webrtc-dtls). DTLS replay protection drops repeated records; batch ids already make replayed batches harmless.
- **Binding.** A session may only `CONNECT` as the gateway id it authenticated as, and every batch inside is still signed with that gateway's token.
- **Datagram size.** Each record adds 37 bytes; the agent subtracts them when it sizes batches to `uplink.mqttsn_max_datagram`.
- **Recovery.** When the store restarts or a NAT forgets the mapping, the agent's acknowledgements stop, it reconnects and makes a new handshake; the WAL keeps every unacknowledged batch meanwhile. Datagrams of a session the store no longer knows are dropped without allocating anything (only a ClientHello creates a session); sessions idle for ten minutes are closed.
- **No forward secrecy.** The PSK suite has no ephemeral key exchange, so someone who records the traffic and later obtains the gateway's token can decrypt it. Rotate tokens when a gateway is retired, or use `wss://` where forward secrecy matters.

Plain `--mqttsn-listen` and `--mqttsn-dtls-listen` can run side by side (different ports) while gateways move over.

## Sign-in for the UI and API

Start the store with `--auth <file>` and every page and API call needs a signed-in user or an API token. Without it the store is open to anyone who can reach it and logs a warning at start.

```sh
edge-auth user ana --role operator  >> /etc/edge-store/auth.toml   # asks for the password twice
edge-auth token grafana --role viewer >> /etc/edge-store/auth.toml # prints the token once, on stderr
edge-store --data /var/lib/edge-store --auth /etc/edge-store/auth.toml \
    --tls-cert /etc/edge-store/cert.pem --tls-key /etc/edge-store/key.pem ...
```

![Sign-in page](screenshots/14-sign-in.png)

- **Users** sign in on `/login` with a name and password. Passwords are stored as Argon2id hashes (PHC strings, made by `edge-auth`). A successful sign-in sets an `edge_session` cookie: `HttpOnly`, `SameSite=Strict`, `Secure` when the store serves TLS (or with `--secure-cookie` behind an HTTPS proxy), valid for `session_hours` (12 by default). The cookie carries the user, the role and an expiry, signed with HMAC-SHA256 under a key kept in `<data>/auth.key` (created on first start, mode 0600). Sign-out (`POST /logout`) clears it; deleting `auth.key` signs everyone out.
- **API tokens** are for scripts, Prometheus and Grafana: `Authorization: Bearer et_...`. The file keeps only their SHA-256, so a leaked file does not leak tokens.
- **Roles**: `viewer` reads everything (the UI, the read API, `/metrics`) and may run counterfactual replays, which change nothing. `operator` may also call endpoints with side effects, such as `POST /api/notify/test`. Any other `POST` from a viewer is refused with 403.
- **Agents are not affected**: ingest (`/ingest`, `/api/ingest`) and the agent side of over-the-air updates (`/api/ota/{gw}/...`, `/api/ota/files/...`) stay open to gateways, which authenticate every batch and report with their own gateway token (`--tokens`). The operator overview `GET /api/ota` needs a sign-in.

The file is re-read within five seconds of a change, so users and tokens can be added or revoked without a restart. A session is bound to the user's current password hash and role: changing either, or removing the user, ends that user's existing sessions. Five wrong passwords for one name lock that name out for a minute; unknown names take as long to refuse as known ones. Requests that change something with a session cookie must come from the store's own origin (an `Origin` header naming another host is refused), on top of `SameSite=Strict`.

Without TLS, passwords and session cookies cross the network in clear: serve the store with `--tls-cert`/`--tls-key` or behind an HTTPS reverse proxy. The sample file is `deploy/auth.example.toml`:

```toml
{{#include ../../../deploy/auth.example.toml}}
```

## Over-the-air updates

Rule and probe bundles are signed offline with an Ed25519 key that never goes near the store, and every agent pins the public key. The store only serves bundles; a compromised store or network cannot make an agent load probes or rules that were not signed with that key, cannot roll a gateway back to an older bundle, and cannot swap a probe object after signing (each file's SHA-256 is in the signed manifest). Agents sign their status reports with their uplink token. Details in [Over-the-air updates](ota.md#security-model).

Keep the signing key offline, for example on the machine that builds the probes, and copy published bundle directories to the store. The demo key in `deploy/demo/ota-demo.key` is public and must never be trusted by a real gateway.

## Notifications

Webhook notifications are signed with HMAC-SHA256 when the sink has a `secret` (`X-Edge-Twin-Signature: sha256=<hex>`), so the receiver can check they came from the store. Secrets in the alerts file can be read from the environment (`${NAME}`) so the file itself holds none. SMTP uses STARTTLS or implicit TLS unless `tls = "none"` is set for a local relay. See [Alert notifications](alerting.md).

## Threat model

Without `--auth`, anyone who can reach the store can read every gateway's data, run counterfactual replays and send test notifications. With it, only signed-in users and API tokens can, within their role.

| Threat | Protection |
|---|---|
| A device that is not a gateway writes events | Per-gateway tokens: unsigned or wrongly signed batches are refused |
| One gateway writes into another's stream | The token is per gateway and the batch names the gateway it signs for |
| Replayed or duplicated batches | Batch ids are strictly increasing; replays are acknowledged and ignored |
| Eavesdropping on the uplink | `wss://` (rustls, with the post-quantum hybrid key exchange) or `mqttsn+dtls://` (DTLS 1.2, AES-128-GCM, PSK from the gateway token) |
| A compromised store pushes malicious probes or rules | Bundles are verified against a public key pinned on each gateway |
| Rollback to an old, vulnerable bundle | Agents only apply versions newer than the one they run |
| Forged over-the-air status reports | Reports are signed with the gateway's token |
| Forged alert webhooks | HMAC signature on every webhook with a secret |
| Unauthorised reads of the UI and API | `--auth`: users with Argon2id passwords, signed session cookies, hashed API tokens, viewer and operator roles |
| Password guessing | Five failures lock a name out for a minute; Argon2id makes offline guessing slow |
| Cross-site requests riding on a session | `SameSite=Strict` cookies and an `Origin` check on every request that changes something |

