# Command-line tools

Four binaries ship in the release tarballs and the Docker image. The text below is their `--help` output.

## edge-store

The event store, digital twin, web UI and over-the-air bundle server. Sizes accept `K`, `M`, `G` and `T` suffixes (powers of 1,024); durations accept `s`, `m`, `h` and `d`.

```text
Event store + time-travel twin server

Usage: edge-store [OPTIONS]

Options:
      --listen <LISTEN>
          Address for agent ingest (WebSocket /ingest, POST /api/ingest) and the UI [default: 0.0.0.0:7070]
      --data <DATA>
          Data directory (one sub-directory per gateway) [default: ./data]
      --dbc <DBC>
          DBC file for CAN signal decoding (default: built-in sample)
      --rules <RULES>
          Production anomaly rules, JSON (default: built-in sample)
      --reorder-window-ms <REORDER_WINDOW_MS>
          Reorder window in kernel-time milliseconds [default: 50]
      --snapshot-every-events <SNAPSHOT_EVERY_EVENTS>
          [default: 10000]
      --snapshot-every-secs <SNAPSHOT_EVERY_SECS>
          [default: 30]
      --no-fsync
          Skip fsync (faster, but an acknowledged batch can be lost on power loss)
      --tokens <TOKENS>
          Gateway tokens: one `<gateway id hex> <token>` per line. When given, only batches signed by a listed gateway with its own token are accepted
      --tls-cert <TLS_CERT>
          PEM certificate chain: serve HTTPS and WSS instead of plain HTTP
      --tls-key <TLS_KEY>
          PEM private key for --tls-cert
      --mqttsn-listen <MQTTSN_LISTEN>
          Also accept agents over MQTT-SN (UDP) on this address, e.g. 0.0.0.0:1884
      --mqttsn-dtls-listen <MQTTSN_DTLS_LISTEN>
          Also accept agents over MQTT-SN inside DTLS 1.2 (encrypted, PSK from the gateway tokens; needs --tokens) on this address, e.g. 0.0.0.0:1885
      --retain-bytes <RETAIN_BYTES>
          Disk budget per gateway (log, snapshots, alerts), e.g. 2G or 500M. When exceeded, the oldest log segments are removed; the twin state at the new first event is kept as a snapshot
      --retain-for <RETAIN_FOR>
          Remove log segments whose newest event was written longer ago than this, e.g. 30d or 12h
      --no-pack
          Keep sealed segments uncompressed (they are LZ4-packed by default)
      --segment-events <SEGMENT_EVENTS>
          Events per log segment, the unit of packing and retention [default: 262144]
      --alerts <ALERTS>
          Alert notifications (Slack, webhooks, email): a TOML file, see deploy/alerts.example.toml
      --ota-dir <OTA_DIR>
          Serve over-the-air bundles (probes and rules) published here with `edge-ota publish`
      --auth <AUTH>
          Users and API tokens for the web UI and the read API (TOML, see deploy/auth.example.toml; make entries with edge-auth). Without it, anyone who can reach the store can read everything
      --secure-cookie
          Mark session cookies Secure. Implied by --tls-cert; set it when a TLS reverse proxy serves the store
      --maintain-secs <MAINTAIN_SECS>
          How often packing and retention run, in seconds [default: 10]
  -h, --help
          Print help
```

## edge-agent

The gateway agent. Most settings live in its [configuration file](configuration.md#agent-agenttoml); the flags override a few of them and drive the simulator.

```text
eBPF edge gateway agent

Usage: edge-agent [OPTIONS]

Options:
  -c, --config <CONFIG>
          TOML configuration (see deploy/agent.toml)
      --store-url <STORE_URL>
          Override `store_url`
      --wal-dir <WAL_DIR>
          Override `wal.dir`
      --gateway-id <GATEWAY_ID>
          Override `gateway_id` (hex)
      --probes <PROBES>
          Override `probes.path`
      --can <CAN>
          Override `probes.can_interfaces` (comma separated, empty string = none)
      --simulate
          Generate synthetic CAN/drop/alert traffic instead of loading probes
      --sim-rate <SIM_RATE>
          Simulated CAN frames per second [default: 2000]
      --sim-incident-secs <SIM_INCIDENT_SECS>
          Spread a scripted incident over this many seconds (0 = no incident) [default: 60]
      --sim-seed <SIM_SEED>
          Seed of the simulated traffic (different gateways, different values) [default: 24301]
      --sim-ring-fill <SIM_RING_FILL>
          Simulate a kernel ring buffer this full (percent): above 75% the agent sheds load, at 95% and up some events are lost in the kernel [default: 0]
      --run-for <RUN_FOR>
          Stop after this many seconds (default: run until Ctrl-C)
      --list-drop-reasons
          Print this kernel's `enum skb_drop_reason` (from BTF) and exit. Drop events carry the numeric reason; the numbering differs between kernels
  -h, --help
          Print help
```

## edge-ota

Signs and publishes [over-the-air bundles](ota.md). Run it where the signing key lives; `publish` writes into the store's `--ota-dir` (or a local copy of it).

```text
Sign and publish over-the-air bundles of eBPF probes and rules

Usage: edge-ota <COMMAND>

Commands:
  keygen   Create an Ed25519 key pair: OUT.key (secret, keep it off the store) and OUT.pub (goes into every agent's `[ota] public_key`)
  publish  Sign and write a bundle into the store's OTA directory
  list     List published bundles, verifying them if a public key is given
  help     Print this message or the help of the given subcommand(s)

Options:
  -h, --help  Print help
```

### edge-ota keygen

```text
Create an Ed25519 key pair: OUT.key (secret, keep it off the store) and OUT.pub (goes into every agent's `[ota] public_key`)

Usage: edge-ota keygen --out <OUT>

Options:
      --out <OUT>  Path prefix of the two key files
  -h, --help       Print help
```

### edge-ota publish

```text
Sign and write a bundle into the store's OTA directory

Usage: edge-ota publish [OPTIONS] --key <KEY> --dir <DIR>

Options:
      --key <KEY>           Secret key from `keygen`
      --dir <DIR>           The store's --ota-dir
      --version <VERSION>   Bundle version: higher than every published one. Default: next
      --rules <RULES>       Rules (TOML): policies, connect_allow and critical_can_ids, as in agent.toml. They replace the gateway's rules
      --probes <ARCH=PATH>  Probe object for one architecture: ARCH=PATH (x86_64, aarch64). Repeat for more architectures
      --gateway <GATEWAYS>  Only these gateways (hex ids); all if none
      --notes <NOTES>       Free text shown in `list`, the API and agent logs [default: ""]
  -h, --help                Print help
```

### edge-ota list

```text
List published bundles, verifying them if a public key is given

Usage: edge-ota list [OPTIONS] --dir <DIR>

Options:
      --dir <DIR>                The store's --ota-dir
      --public-key <PUBLIC_KEY>  Public key file from `keygen` (.pub): check every bundle's signature
  -h, --help                     Print help
```

## edge-auth

Makes entries for the `--auth` file. Both commands print a TOML block to standard output, to append to the file; the store picks up the change within five seconds.

```text
Make users and API tokens for edge-store --auth

Usage: edge-auth <COMMAND>

Commands:
  user   A user who signs in to the web UI. The password is read from stdin (one line; at a terminal, typed twice)
  token  An API token for scripts and Prometheus (Authorization: Bearer)
```

Both take `--role viewer` (the default: the UI, the read API, counterfactual replays, `/metrics`) or `--role operator` (also actions with side effects, such as test notifications). Passwords must be at least 10 characters.

```sh
$ edge-auth user ana --role operator >> /etc/edge-store/auth.toml
Password for ana:
Again:
$ edge-auth token grafana >> /etc/edge-store/auth.toml
Token (shown once, give it to the client): et_c9fc41d0...
```

## Scripts

| Script | What it does |
|---|---|
| `scripts/build-probes.sh` | Builds the eBPF object (`EDGE_BPF_TARGET_ARCH=aarch64` for arm64 gateways) |
| `scripts/build-release.sh` | Release tarballs for x86_64 and aarch64 with `cargo zigbuild` against glibc 2.31 |
| `scripts/kernel-test.sh` | Loads the probes on the running kernel and checks CAN, drop and syscall capture end to end |
| `scripts/kernel-ota-test.sh` | Over-the-air rules, probe switch and a broken probe bundle on the running kernel |
| `scripts/bench-overhead.sh` | Gateway CPU overhead at 10,000 CAN frames/s on `vcan0` |
| `scripts/bench-cpu.sh` | CPU use of an agent that is already running, for measuring on a real board |
| `scripts/vcan-setup.sh` | Creates a virtual CAN interface |
| `scripts/can-traffic.sh` | CAN traffic at a given rate with can-utils |
| `scripts/netem.sh` | Impairs or partitions a network interface for partition-tolerance tests |
