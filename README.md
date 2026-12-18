# eBPF Edge Gateway with a Time-Travel Digital Twin

[![CI](https://github.com/Y2marcos/ebpf-edge-twin/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Y2marcos/ebpf-edge-twin/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

An embedded Linux gateway that captures SocketCAN traffic, silent kernel packet drops and out-of-policy syscalls with eBPF, survives uplink outages with a flash-safe write-ahead log, and streams everything over WebSocket or MQTT-SN (plain or inside DTLS) to an event-sourced digital twin. The twin rebuilds the gateway's state at any past instant in a few milliseconds, learns what normal traffic looks like on each gateway and flags departures from it, including a sensor that stops agreeing with its peers, points at where each incident began, and replays recorded incidents against modified detection rules side by side with production. A fleet view shows the health, loss counters and disk use of every gateway at once. The UI and API sit behind a sign-in with viewer and operator roles. Alerts go to Slack, webhooks or email with their root-cause hint, and wait on disk while a sink is down; the store keeps each gateway within a disk budget with LZ4-packed segments; and new detection rules or eBPF probes reach the gateways over the air, signed offline, without a reflash.

Everything is Rust. The kernel probes are written with [aya](https://aya-rs.dev) (`aya-ebpf`, `no_std`) and compiled to BPF bytecode on the build host, so the gateway's root filesystem needs no LLVM, clang, libbpf or kernel headers: just one agent binary, one BPF object and a kernel built with BTF.

**Documentation:** the full documentation (quick start, architecture, operations, HTTP API and CLI reference, rustdoc) is an mdBook in [`docs/book`](docs/book/src/SUMMARY.md), built and link-checked in CI; see [Documentation](#documentation).

Release tarballs for x86_64 and arm64 (Raspberry Pi CM4, i.MX8) are built in CI, and the repository has a Yocto layer and a Buildroot external tree for putting the agent into a board image. The gateway's monitoring overhead is measured in CI on every push: 1.3% to 2.4% of one core at 10,000 CAN frames/s, against a target of 3%.

![The UI: fleet view, one gateway's twin, scrubbing back to an incident, an alert marker, side-by-side counterfactual replay](docs/screenshots/twin-demo.gif)

## System at a glance

```mermaid
flowchart LR
  subgraph Gateway["Edge gateway"]
    CAN["SocketCAN"] --> Probes["eBPF probes<br/>CAN · drops · syscalls"]
    Probes --> Ring["Ring buffer"]
    Ring --> Agent["Rust edge agent<br/>load shedding · WAL · signing"]
  end

  Agent --> Transport["WebSocket / TLS<br/>or MQTT-SN / DTLS"]
  Transport --> Store["Event store<br/>ordered log · snapshots · retention"]
  Store --> Twin["Digital twin<br/>time travel · anomaly detection"]
  Twin --> UI["Fleet UI & API"]
  Twin --> Alerts["Root-cause alerts"]
  Signer["Offline signing key"] -. signed updates .-> Store
  Store -. signed OTA bundles .-> Agent
```

| **1.3–2.4%** | **5.9 ms p99** | **Exactly once, in order** |
|---|---|---|
| Gateway CPU at 10,000 CAN frames/s | Seek across a 1M-event plain on-disk trace | Delivery over WebSocket and lossy MQTT-SN |

## Contents

- [What is in the box](#what-is-in-the-box)
- [Status: what has been verified, and where](#status-what-has-been-verified-and-where)
- [Architecture](#architecture)
- [Repository layout](#repository-layout)
- [Quick start with Docker](#quick-start-with-docker)
- [Quick start without Docker](#quick-start-without-docker)
- [Running on a real gateway](#running-on-a-real-gateway)
- [Release builds for arm64 boards, Yocto and Buildroot](#release-builds-for-arm64-boards-yocto-and-buildroot)
- [Security: tokens, signed batches, TLS, DTLS and sign-in](#security-tokens-signed-batches-tls-dtls-and-sign-in)
- [The event record](#the-event-record)
- [Layer 1: kernel probes](#layer-1-kernel-probes)
- [Layer 2: edge agent](#layer-2-edge-agent)
- [Layer 3: event store](#layer-3-event-store)
- [Layer 4: digital twin](#layer-4-digital-twin)
- [Anomaly detection](#anomaly-detection)
- [Root-cause hints](#root-cause-hints)
- [Retention and compaction](#retention-and-compaction)
- [Alert notifications](#alert-notifications)
- [Over-the-air updates of probes and rules](#over-the-air-updates-of-probes-and-rules)
- [Fleet view](#fleet-view)
- [Monitoring with Prometheus](#monitoring-with-prometheus)
- [Documentation](#documentation)
- [Screenshots](#screenshots)
- [Validation and benchmarks](#validation-and-benchmarks)
- [Design decisions and deviations from the original design](#design-decisions-and-deviations-from-the-original-design)
- [Limitations and next steps](#limitations-and-next-steps)
- [Development](#development)
- [License](#license)

## What is in the box

| Component | Crate / path | What it does |
|---|---|---|
| Kernel probes | `probes/` (`edge-probes`, `no_std`, BPF target) | TC classifier on `can0`/`vcan0` for CAN and CAN FD frames, `tp_btf/kfree_skb` for drops with the exact `enum skb_drop_reason`, `raw_tp/sys_enter` for per-service syscall allowlists and IPv4/IPv6 `connect()` destination checks. One shared `BPF_MAP_TYPE_RINGBUF`. |
| Shared types | `crates/edge-common` | `TelemetryEvent` (96 bytes, `#[repr(C)]`, no padding) and map value types used by both kernel and user space; portable little-endian wire codec with optional HMAC signatures; the MQTT-SN packet codec; signed over-the-air manifests (Ed25519); a deterministic synthetic traffic generator. |
| Edge agent | `crates/edge-agent` | Loads and attaches the probes, resolves kernel struct offsets from BTF, drains the ring buffer through Tokio `AsyncFd`, sheds load by CAN delta compression, writes batches to a bounded ring of preallocated 64 KiB WAL segments, and streams them over WebSocket (`ws://` or `wss://`) or MQTT-SN over UDP (`mqttsn://`, or encrypted with DTLS 1.2 as `mqttsn+dtls://`), signed with the gateway's token. Applies signed rule and probe updates over the air, with rollback. Also has a `--simulate` mode. |
| Event store | `crates/edge-store` | Per-gateway segmented append-only log with strict `(epoch, ktime_ns, seq_id)` ordering, LZ4 packing of sealed segments and a per-gateway disk budget, a reorder window backed by a crash journal, exactly-once and in-order batch application on any transport, periodic twin snapshots, a persistent index of every alert, per-gateway tokens, TLS, MQTT-SN endpoints (plain and DTLS), sign-in with users, API tokens and roles, Prometheus metrics, alert notifications to Slack, webhooks and email with a persistent outbox, the over-the-air bundle server, the HTTP/WebSocket API and the web UI (fleet view and per-gateway twin). Also ships `edge-ota`, the bundle signing tool, and `edge-auth`, which makes users and API tokens. |
| Digital twin | `crates/edge-twin` | Pure state machine `S_t = f(S_{t-1}, E_t)`: DBC signal decoding with value tables, interface drop counters, process and connection tracking, syscall names per architecture, fixed-limit rules and learned-baseline anomaly detection (per signal, per rate, and across correlated signals), root-cause hints from the onset of every alert. Snapshot + delta seeking, scrubbing, and counterfactual replay. No clocks, no I/O. |
| Documentation | `docs/book` | mdBook site: quick start, architecture, operations guides, HTTP API and CLI reference, with the workspace rustdoc under `api/`. |
| Packaging | `scripts/build-release.sh`, `deploy/yocto`, `deploy/buildroot` | glibc 2.31 compatible release tarballs for x86_64 and aarch64 with the matching probe object, a Yocto layer and a Buildroot external tree. |

## Status: what has been verified, and where

| Item | Result | Where |
|---|---|---|
| Workspace tests | 87 tests, all passing (`cargo test --workspace`), clippy clean with `-D warnings` | Build VM and GitHub Actions |
| Probes compile to BPF | Yes: nightly Rust + bpf-linker 0.13, BPF CPU v3. Stack: classifier 152 B, kfree_skb 32 B, sys_enter 440 B (limit 512 B) | Build VM and GitHub Actions |
| Probes pass the verifier and attach | Yes, all four programs (`can_ingress`, `can_egress`, `kfree_skb`, `sys_enter`) | Linux 6.18 (Firecracker VM) and Linux 7.0.0-1020-azure (GitHub runner) |
| SocketCAN capture | Yes, on `vcan0` in CI: standard, extended (EFF), remote (RTR) and CAN FD frames with exact ids and data, plus 2,000 `cangen` frames in each direction with none missing | Linux 7.0, job `kernel` in `.github/workflows/ci.yml` (`scripts/kernel-test.sh`) |
| `kfree_skb` capture | Yes: UDP to a closed port produces `NO_SOCKET` drops with interface, reason and IPv4 header; the twin raises a drop-burst alert | Linux 6.18 and 7.0 |
| `sys_enter` auditing | Yes: unlisted syscalls, a high-priority `execve`, denied `connect()` to 203.0.113.7:4444, to [2001:db8::7]:4444 and to IPv4-mapped [::ffff:203.0.113.8]:4444; allowlisted IPv4 and IPv6 destinations stay quiet | Linux 6.18 and 7.0 |
| Kernel sequence ids | Contiguous from 0 with no gaps (4,126 kernel events in the CI run) | Linux 6.18 and 7.0 |
| Partition tolerance, WebSocket | 30,000 events written to the WAL with the store down, store started, link cut mid-stream and resumed: every event arrives exactly once, strictly ordered, no unexplained sequence gaps | `crates/edge-agent/tests/partition.rs` |
| MQTT-SN over a bad link | 2,500 batches over a UDP relay that drops 5% of datagrams in each direction and reorders every seventh: every event arrives exactly once and in order | same file |
| TLS and tokens | `wss://` with a private CA; a gateway with the wrong token is refused and nothing is stored; with the right token everything arrives | same file |
| MQTT-SN over DTLS | The same lossy, reordering relay with DTLS 1.2: every event arrives exactly once and in order, and a sniffer on the link finds no MQTT-SN topic or batch in clear; a gateway with the wrong token cannot finish the handshake; the Docker demo's MQTT-SN gateway uses it | same file; job `docker` |
| Sign-in | Pages redirect to `/login`, the API answers 401; sessions and bearer tokens get in; viewers cannot act; tampered cookies, cross-site posts and repeated wrong passwords are refused; agent endpoints stay on gateway tokens | `crates/edge-store/tests/auth.rs` |
| Persistent alert outbox | With the sink down, alerts wait on disk and arrive in order once it is back; after a restart they are delivered without being raised again; old and excess entries are given up and counted | `notify.rs` tests |
| Anomaly detection | On a 30 s synthetic recording with a scripted incident, the learned baselines flag the overheating engine about 1.5 s before the fixed DBC limit, a spoofed engine id (flooding and an impossible rpm), a silent id, a drop burst and a stuck wheel-speed sensor (only visible against the other three wheels), once each, with no other alert | `crates/edge-twin/tests/replay.rs` |
| Docker Compose demo | Store plus three gateways (WebSocket, MQTT-SN over DTLS, and one with a nearly full ring buffer), all with signed batches; the fleet API reports the loaded one as degraded and the others as ok | job `docker` in CI |
| Gateway CPU overhead | 1.31% to 2.39% of one core at 10,000 CAN frames/s on `vcan0` for 30 s, depending on the runner (agent 0.96% to 1.66%, eBPF programs 0.34% to 0.73%); the job fails above 3% | job `overhead` in CI, x86_64 runner, Linux 7.0 |
| arm64 release build | Agent and store cross-compiled for `aarch64-unknown-linux-gnu` against glibc 2.31; the arm64 agent runs end to end under `qemu-aarch64` (simulated traffic into the store, twin reports architecture `aarch64`) | job `release` in CI |
| Seek speed, 1M events | p99 5.2 ms in memory, p99 5.9 ms from plain on-disk segments, p99 9.1 ms from LZ4-packed segments (target 150 ms) | Build VM |
| Storage and retention | 104 bytes per event in the live segment, about 9 in packed segments; with a disk budget the oldest segments are removed and the twin state at the new first event is kept, so every remaining event shows exactly as before; an interrupted retention is finished on restart | `log.rs` and `partition.rs` tests; demo store with 6M events |
| Root-cause hints | All five scripted faults traced back to where they began (the coolant drift 2.2 s before its alert, the first spoofed frame, the last frame before a silence, the first drop of a burst, the `execve` before a denied `connect()`) | `crates/edge-twin/tests/replay.rs` |
| Alert notifications | Slack, signed webhooks and email (against a local SMTP server) delivered with the root-cause hint; retries, rate limits and repeat folding | `notify.rs` tests; job `docker` checks that signed webhooks arrive |
| Over-the-air updates | Rules applied to the live BPF maps without a reload, probes switched with a new epoch, broken probes reported as failed with the old ones still running; forged and tampered bundles rejected | `crates/edge-agent/tests/ota.rs`; `scripts/kernel-ota-test.sh` on Linux 7.0 in job `kernel`; job `docker` |
| Documentation site | mdBook plus rustdoc, built with `-D warnings` and link-checked | job `docs` |
| Real CAN hardware and boards, LTE latency, Yocto and Buildroot images | Not done yet: needs a CM4 or i.MX8 board, a CAN bus and a cellular link. The Yocto and Buildroot files have not been built into an image | |

## Architecture

```
 Gateway (Raspberry Pi CM4 / i.MX8M Plus / QEMU aarch64)                       Host or cloud
 ┌────────────────────────────────────────────────────────────┐             ┌──────────────────────────────────────┐
 │ kernel                                                     │             │ edge-store                           │
 │  can0 ──TC ingress/egress──► can_ingress / can_egress ─┐   │             │                                      │
 │  any skb ──tp_btf/kfree_skb──► kfree_skb ──────────────┼─► │             │  /ingest (WebSocket, TLS optional)   │
 │  syscalls ──raw_tp/sys_enter──► sys_enter ─────────────┘   │             │  udp :1884 (MQTT-SN)                 │
 │   maps: EVENTS (ringbuf), SEQ, STATS, SKB_LAYOUT, POLICY,  │             │     │ token check (HMAC-SHA256)      │
 │         CONNECT_ALLOW, CONNECT_ALLOW6, ALERT_SEEN          │             │     │ in order by prev_batch_id      │
 ├─────────────────────────── EVENTS ringbuf ─────────────────┤             │     │ exactly once by batch_id       │
 │ edge-agent (Tokio)                                         │             │     ▼                                │
 │  AsyncFd drain ─► load shedder ─► batcher ─► WAL ring ─────┼─ WebSocket ►│  reorder window (+ journal)          │
 │  (epoll wakeup)   (delta compress  (+ agent   (64 KiB      │  or MQTT-SN │     │ strict (epoch, ktime, seq)     │
 │                    above 75% fill)  stats)     segments)   │  signed     │     ▼                                │
 │  BTF offset resolver, clock offset, uplink with backoff    │ ◄── acks ── │  segmented log ─► snapshots          │
 │                                                            │             │     │  LZ4 packing, disk budget      │
 │  OTA client: verify ─► rules into maps / switch probes ◄───┼─ bundles ── │     ▼                                │
 │              (pinned Ed25519 key)      (rollback)          │  reports ─► │  digital twin: seek, scrub,          │
 └────────────────────────────────────────────────────────────┘             │  counterfactual, root-cause hints    │
                                                                            │     │                                │
                       edge-ota publish (offline signing key) ─────────────►│  OTA bundles (--ota-dir)             │
                                                                            │  notifier ─► Slack, webhooks, email  │
                                                                            │  web UI, HTTP API, /metrics          │
                                                                            └──────────────────────────────────────┘
```

| Layer | Runtime | Responsibility | Constraint honoured |
|---|---|---|---|
| 1. Kernel probes | `aya-ebpf`, `no_std` | Emit fixed-size events for CAN frames, drops and policy violations into one ring buffer | 512-byte stack, no heap, bounded loops only, events built in place inside the reserved ring-buffer slot |
| 2. Edge agent | Rust, aya, Tokio | Drain, stamp clock offsets, shed load, batch, persist, sign, stream; apply signed updates | Keeps recording through network partitions; WAL is bounded and flash-friendly |
| 3. Event store | Rust, axum, rustls | Immutable per-gateway streams, snapshots, retention, authentication, notifications, update distribution | Strict monotonic order by kernel time and sequence id, exactly-once ingest on TCP and UDP, bounded disk |
| 4. Digital twin | Rust (pure) + web UI | Rebuild state at any instant, detect anomalies, explain alerts, replay incidents against new rules | Transition function reads nothing but its inputs |

The [architecture chapter](docs/book/src/architecture.md) of the documentation follows one CAN frame through all four layers and lists where every piece of state lives.

## Repository layout

```
.
├── Cargo.toml                  workspace (common, twin, store, agent)
├── Dockerfile                  store + agent image for the demo
├── docker-compose.yml          store, three simulated gateways and a webhook receiver for alerts
├── probes/                     eBPF programs (separate crate: nightly + bpfel-unknown-none)
│   ├── src/main.rs
│   ├── build.rs                selects pt_regs layout / syscall numbers per target arch
│   └── .cargo/config.toml      target, build-std, bpf-linker, BPF CPU v3
├── crates/
│   ├── edge-common/            TelemetryEvent, map types, wire codec, MQTT-SN codec, OTA manifests, synthetic traffic
│   ├── edge-agent/             agent binary: probes, BTF, shedder, WAL, uplinks (WebSocket, MQTT-SN, DTLS), OTA client, simulator
│   ├── edge-store/             store binary: segmented log, retention, snapshots, API, TLS, MQTT-SN and DTLS, sign-in,
│   │                           notifications with outbox, OTA server, metrics, ui.html; edge-ota, edge-auth
│   └── edge-twin/              pure twin: DBC decoder, state, rules, root-cause hints, syscall names, replay
├── deploy/
│   ├── agent.toml              commented agent configuration
│   ├── alerts.example.toml     alert notifications: Slack, webhook, email
│   ├── auth.example.toml       users and API tokens for the UI and API (--auth)
│   ├── demo/                   tokens, agent configs, alerts, OTA demo key and rules, webhook receiver
│   ├── yocto/meta-edge-twin/   Yocto layer: agent recipe (from source or from the release tarball), kernel config
│   ├── buildroot/              Buildroot external tree: agent package, kernel config fragment
│   ├── twin/gateway.dbc        sample DBC (matches the simulator)
│   ├── twin/rules.json         sample production rules
│   ├── kernel/bpf.config       Kconfig fragment for Yocto / Buildroot
│   └── systemd/                unit files for agent and store
├── scripts/                    build-probes, build-release, build-docs, kernel-test, kernel-ota-test, bench-overhead,
│                               vcan setup, CAN traffic, netem, check-docs
└── docs/
    ├── book/                   documentation site (mdBook): book.toml, src/*.md
    └── screenshots/
```

## Quick start with Docker

```sh
docker compose up --build
```

Then open http://localhost:7070. The store runs with a 1 GB disk budget per gateway, alert notifications and an over-the-air bundle directory. Three simulated gateways stream into it: `00c0ffee00000002` over WebSocket at 3,000 CAN frames/s, `00c0ffee00000003` over MQTT-SN (UDP) at 1,000 frames/s, and `00c0ffee00000004`, whose simulated ring buffer runs 97% full so that its agent sheds load and loses events in the kernel. Each signs its batches with its own token from `deploy/demo/tokens`, and the store refuses anything else. On the first two, a scripted incident unfolds over the first 90 to 120 seconds: a wheel-speed id goes silent, the coolant temperature climbs, a burst of packet drops, a compromised service runs `execve` and connects to an unknown host, and someone injects spoofed engine frames. Prometheus metrics are at http://localhost:7070/metrics.

```sh
docker compose logs -f alert-sink                    # live alerts, each with its root-cause hint
curl -X POST http://localhost:7070/api/notify/test   # a test notification to every sink

# A signed rules update to every gateway, over the air (demo key)
docker compose exec store edge-ota publish --key /etc/edge-demo/ota-demo.key \
    --dir /data/ota --rules /etc/edge-demo/ota-rules.toml --notes "demo rules"
curl -s http://localhost:7070/api/ota                # which gateway runs which bundle
```

The **Fleet** tab (http://localhost:7070/#fleet) shows every gateway's health, event rate and loss and drop counters; click a card to open that gateway's twin. In the **Twin** tab, drag on the timeline, use the slider or the arrow keys (Shift for 1,000 events) to scrub; hover an alert marker to see what it was and click it to jump to the event that raised it and open its root-cause hint. The counterfactual panel at the bottom replays a range of the log under production rules and under edited rules and shows both side by side.

## Quick start without Docker

Needs Rust 1.98 or newer on Linux or macOS. No root and no CAN hardware: the agent's simulator generates CAN, drop and syscall-alert events paced against the real monotonic clock.

```sh
cargo build --release

# Terminal 1: event store + twin UI on http://127.0.0.1:7070, MQTT-SN on udp 1884
./target/release/edge-store --data ./data --mqttsn-listen 127.0.0.1:1884

# Terminal 2: simulated gateway over WebSocket
./target/release/edge-agent --simulate --sim-rate 3000 --sim-incident-secs 60 \
    --gateway-id 00c0ffee00000002 --wal-dir ./data/wal2 \
    --store-url ws://127.0.0.1:7070/ingest

# Terminal 3 (optional): a second gateway over MQTT-SN
./target/release/edge-agent --simulate --sim-rate 1000 \
    --gateway-id 00c0ffee00000003 --wal-dir ./data/wal3 \
    --store-url mqttsn://127.0.0.1:1884
```

Add `--sim-ring-fill 97` to an agent to see a degraded gateway in the fleet view, and `--sim-seed N` to give each simulated gateway different values. Without `--tokens` the store accepts unsigned batches from anyone and says so in its log; that is fine on a laptop. To see partition tolerance, stop the store for a while and start it again: the agents keep writing to their WALs and drain them in order once the store is back.

## Running on a real gateway

**1. Kernel.** Merge `deploy/kernel/bpf.config` into the board's kernel configuration. The important options are `CONFIG_BPF_SYSCALL`, `CONFIG_BPF_JIT` (needed on ARM64 for near-native probe speed), `CONFIG_DEBUG_INFO_BTF` (provides `/sys/kernel/btf/vmlinux`), `CONFIG_NET_CLS_BPF` and `CONFIG_CAN_VCAN`. Minimum kernel version is 5.17.

**2. Build the probes** (on the build host, not the gateway):

```sh
rustup toolchain install nightly --component rust-src
cargo install bpf-linker            # or unpack a release tarball from github.com/aya-rs/bpf-linker
scripts/build-probes.sh             # -> probes/target/bpfel-unknown-none/release/edge-probes
EDGE_BPF_TARGET_ARCH=aarch64 scripts/build-probes.sh   # for an arm64 gateway
```

**3. Build the agent** for the gateway: `scripts/build-release.sh` (see [Release builds](#release-builds-for-arm64-boards-yocto-and-buildroot)) produces a tarball with the agent, the store and the probe object for the target, or download one from the repository's releases.

**4. Install** `edge-agent` to `/usr/bin`, the probe object to `/usr/lib/edge-agent/edge-probes`, `deploy/agent.toml` to `/etc/edge-agent/agent.toml` (set `gateway_id`, `store_url`, the token, interfaces and policies), and `deploy/systemd/edge-agent.service`.

**5. Try it on `vcan0` first.** `scripts/kernel-test.sh` is the automated version of this (it is what CI runs):

```sh
sudo scripts/vcan-setup.sh vcan0
sudo ./target/release/edge-agent -c deploy/agent.toml --can vcan0 --store-url ws://<store>:7070/ingest
scripts/can-traffic.sh vcan0 10000      # about 10,000 frames/s with can-utils
```

**6. Pick the transport** with the scheme of `store_url`:

| `store_url` | Transport | Use it for |
|---|---|---|
| `ws://host:7070/ingest` | WebSocket over TCP | Trusted networks, development |
| `wss://host:7070/ingest` | WebSocket over TLS | Ethernet or Wi-Fi backhaul over untrusted networks |
| `mqttsn://host:1884` | MQTT-SN over UDP | Lossy cellular links (LTE, NB-IoT) where TCP stalls; batches are sized to one datagram (`uplink.mqttsn_max_datagram`, default 1,400 bytes) |
| `mqttsn+dtls://host:1885` | MQTT-SN inside DTLS 1.2 | The same links when the traffic must not be readable; the key is derived from the gateway token |

**7. Impair the network** to test partition tolerance: `sudo scripts/netem.sh eth0 partition`, then `sudo scripts/netem.sh eth0 clear`.

`edge-agent --list-drop-reasons` prints the running kernel's `enum skb_drop_reason`, which is how to read the numeric reasons in the UI (the numbering differs between kernel versions).

## Release builds for arm64 boards, Yocto and Buildroot

```sh
pip install ziglang cargo-zigbuild          # once
scripts/build-release.sh                    # dist/edge-twin-<version>-{aarch64,x86_64}-linux-gnu.tar.gz + SHA256SUMS
TARGETS=aarch64 scripts/build-release.sh    # only the arm64 tarball
```

One generic ARMv8-A build covers the Raspberry Pi CM4 (Cortex-A72) and the i.MX8M Plus (Cortex-A53). The binaries are linked with `cargo zigbuild` against glibc 2.31, so they run on Raspberry Pi OS bookworm, Debian 11 and newer, Ubuntu 20.04 and newer, and Yocto kirkstone and newer, regardless of the build host's glibc. Each tarball holds `bin/edge-agent`, `bin/edge-store`, `lib/edge-agent/edge-probes` (the eBPF object built for that architecture, with its `pt_regs` layout and syscall numbers), the sample configuration, DBC and rules, the systemd units and the kernel config fragment.

The CI job `release` builds both tarballs on every push, runs the arm64 agent under `qemu-aarch64` against a store on the runner, uploads the tarballs as a build artifact, and publishes them as a GitHub release when a `v*` tag is pushed.

**Yocto** (`deploy/yocto/meta-edge-twin`). `edge-agent-bin` installs the release tarball (no Rust toolchain in the build); `edge-agent` builds the agent from source with meta-rust-bin and takes only the eBPF object from the tarball; a `linux-%.bbappend` adds the BPF and BTF kernel options. Add the layer and `IMAGE_INSTALL:append = " edge-agent-bin"`; `MACHINE = "raspberrypi4-64"` (meta-raspberrypi) and `MACHINE = "imx8mp-lpddr4-evk"` (meta-imx) use the same tarball.

**Buildroot** (`deploy/buildroot`). An external tree with an `edge-agent` package built through Buildroot's cargo infrastructure, plus a kernel config fragment: `make BR2_EXTERNAL=.../deploy/buildroot raspberrypicm4io_64_defconfig` (or `imx8mpevk_defconfig`), enable the package under External options, and add `board/linux-bpf.fragment` to the kernel config fragments.

Both follow the documented recipe and package conventions, but neither has been run through a full image build yet; the checksums are filled in once the first tagged release exists.

## Security: tokens, signed batches, TLS, DTLS and sign-in

**Per-gateway tokens.** The store's `--tokens` file lists one `<gateway id> <token>` per line (generate tokens with `openssl rand -hex 32`). The agent has the same token in `uplink.token` or `uplink.token_file`, and appends an HMAC-SHA256 over every batch, keyed with it. With a tokens file the store accepts a batch only if its gateway is listed and the signature matches that gateway's token, compared in constant time. So an unknown client cannot write at all, and a gateway can only write its own stream. Replayed batches are harmless: batch ids are strictly increasing, so a replay is acknowledged and ignored. Signing works the same on every transport, including MQTT-SN over plain UDP.

**TLS.** `edge-store --tls-cert cert.pem --tls-key key.pem` serves the UI, the API and agent ingest over HTTPS and WSS (rustls with the aws-lc-rs provider, which includes the post-quantum hybrid key exchange). Agents use `wss://` URLs; for a private CA or a self-signed store certificate set `uplink.ca_file`, otherwise the Web PKI roots built into the agent are used.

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

**MQTT-SN over DTLS.** Plain MQTT-SN is authenticated and tamper-proof through the signatures, but readable. With `store_url = "mqttsn+dtls://host:1885"` on the agent and `--mqttsn-dtls-listen 0.0.0.0:1885` on the store, the same datagrams travel inside DTLS 1.2 (`TLS_PSK_WITH_AES_128_GCM_SHA256`, extended master secret). There are no certificates: the PSK identity is the gateway id and the key is derived from its token, so a gateway that is not in the tokens file cannot finish a handshake, and a session may only connect as the gateway it authenticated as. The PSK suite has no forward secrecy; `wss://` has.

**Sign-in for the UI and API.** Without `--auth` the store is open to anyone who can reach it. With `--auth /etc/edge-store/auth.toml` every page and API call needs a user signed in on `/login` (Argon2id passwords, an `HttpOnly`, `SameSite=Strict` session cookie signed with HMAC-SHA256) or an API token (`Authorization: Bearer et_...`, stored only as its SHA-256). `viewer` reads everything and may run counterfactual replays; `operator` may also call endpoints with side effects. Agent ingest and the agent side of over-the-air updates stay on the gateway tokens. The file is re-read within seconds, so users and tokens are added or revoked without a restart; five wrong passwords lock a name out for a minute.

```sh
edge-auth user ana --role operator  >> /etc/edge-store/auth.toml   # asks for the password twice
edge-auth token grafana             >> /etc/edge-store/auth.toml   # prints the token once
edge-store --data /var/lib/edge-store --tokens /etc/edge-store/tokens --auth /etc/edge-store/auth.toml \
    --tls-cert /etc/edge-store/cert.pem --tls-key /etc/edge-store/key.pem
```

The sample is `deploy/auth.example.toml`; details in [docs/book/src/security.md](docs/book/src/security.md).

## The event record

One fixed-size record flows from the kernel to the twin unchanged:

```rust
#[repr(C)]
pub struct TelemetryEvent {
    pub timestamp_ns: u64,      // bpf_ktime_get_ns() (CLOCK_MONOTONIC)
    pub seq_id: u64,            // per-gateway atomic counter (bit 63 set = agent-generated)
    pub kind: u8,               // 1 CAN frame, 2 skb drop, 3 syscall alert, 4 agent stats
    pub flags: u8,              // kind-specific bits (EFF/RTR/ERR/FD/EGRESS, ...)
    pub payload_len: u16,
    pub ifindex: u32,
    pub pid: u32,
    pub code: u32,              // CAN id, skb_drop_reason, or syscall NR
    pub payload: [u8; 64],      // CAN FD data, L3 header, or comm/uid/sockaddr
}                               // 96 bytes, 8-byte aligned, no padding
```

| `kind` | `code` | `flags` | `payload` |
|---|---|---|---|
| 1 CAN frame | 11-bit or 29-bit id (masked) | `EFF`, `RTR`, `ERR`, `FD`, `EGRESS` | up to 8 (CAN) or 64 (CAN FD) data bytes |
| 2 skb drop | `enum skb_drop_reason` | `L3_PAYLOAD`, `IIF_FALLBACK` | first 64 bytes from the network header |
| 3 syscall alert | syscall number | `SYSCALL_NOT_ALLOWED`, `UID_MISMATCH`, `CONNECT_DENIED`, `HIGH_PRIORITY` | comm (16), uid (4), `sockaddr_in` or `sockaddr_in6` (28) |
| 4 agent stats | 0 | 0 | cumulative kernel losses, shed frames, WAL drops (3 x u64), gateway CPU architecture |

Everything that leaves the gateway is re-encoded field by field in little-endian (`crates/edge-common/src/wire.rs`), so an aarch64 gateway and an x86_64 store always agree on the bytes. A batch is a 72-byte header (gateway, epoch, batch id, clock offset, send time, loss counters, id of the previous batch), the events, a CRC32 and, when signed, the 32-byte HMAC.

## Layer 1: kernel probes

Source: `probes/src/main.rs`.

**SocketCAN capture (`classifier`, TC ingress and egress).** Attached to each configured CAN interface. It checks `skb->protocol` for `ETH_P_CAN` (0x000C) or `ETH_P_CANFD` (0x000D), reads `can_id` and length from the frame header, masks the 11-bit or 29-bit identifier, records the EFF/RTR/ERR bits, and copies 8 or 64 data bytes with constant-size loads straight into the reserved ring-buffer slot. It returns `TC_ACT_UNSPEC`, so it only observes and never changes forwarding. No socket is opened, so the kernel never clones the `sk_buff` for it. On kernels 6.6 and newer aya attaches through TCX links; older kernels use the netlink `clsact` path.

**Silent drop tracking (`tp_btf/kfree_skb`).** The BTF tracepoint receives `(skb, location, reason[, rx_sk])`; `reason` is the third argument on every kernel since 5.17. Normal consumption (`SKB_CONSUMED`) is skipped. For real drops the probe records the reason, `skb->dev->ifindex` (falling back to `skb->skb_iif`), and 64 bytes from `skb->head + skb->network_header`.

Rust eBPF does not yet emit CO-RE field relocations for hand-written kernel structs, so the agent performs that relocation itself: it parses `/sys/kernel/btf/vmlinux` at start-up (`crates/edge-agent/src/btf.rs`, including members nested in anonymous unions such as `struct_group()` in `sk_buff`) and writes the offsets into the `SKB_LAYOUT` map. The same probe object therefore runs on any BTF-enabled kernel: the resolved `sk_buff` layout differs between the two kernels it was tested on (`skb_iif` at 144 on 6.18 and at 148 on 7.0, for example), and capture works on both.

**Behavioural syscall auditing (`raw_tp/sys_enter`).** The `POLICY` hash map maps a service's `comm` to an expected UID and a 512-bit syscall bitmask. Processes that are not listed cost one helper call and one hash lookup and are otherwise ignored, so steady-state I/O of the rest of the system adds nothing. For listed services the probe raises an alert when the syscall is not in the mask, when the UID differs, or when `connect()` targets an address that is not allowed. The `sockaddr` is read from user memory through the architecture's `pt_regs`: first 16 bytes, and the full 28-byte `sockaddr_in6` only when the family is `AF_INET6`, so a short IPv4 buffer at the end of a page is never over-read. IPv4 destinations are checked against `CONNECT_ALLOW`, IPv6 ones against `CONNECT_ALLOW6`, and IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) against the IPv4 list. `execve`, `execveat`, `ptrace`, `init_module`, `finit_module`, `bpf` and `unshare` are flagged high priority. Identical alerts (same pid, syscall and destination) are rate-limited to one per second through an LRU map, so a misbehaving service cannot flood the ring.

**One shared ring buffer.** `BPF_MAP_TYPE_RINGBUF` (1 MiB by default) keeps a single ordered stream across CPUs and costs far less memory than per-CPU perf buffers on a 256 MB board. Each event is built in place inside `bpf_ringbuf_reserve()` memory. When reserve fails the probe increments `STATS[RINGBUF_RESERVE_FAILED]`, which the agent reports and the twin turns into a `KernelLoss` alert. Every 64th event the probe samples `BPF_RB_AVAIL_DATA` and `BPF_RB_RING_SIZE` so the agent knows the fill level.

**Sequence ids.** `SEQ` is a one-slot array; the probe takes `atomic_fetch_add` only after a successful reserve, so events lost in the kernel do not consume ids and any later gap means loss after the kernel. This needs BPF CPU v3 (kernel 5.12 or newer).

## Layer 2: edge agent

Source: `crates/edge-agent/src/`.

- **Ring-buffer drain (`probes.rs`).** The ring buffer's fd is registered with Tokio's `AsyncFd`; the task sleeps in epoll until the kernel signals data, then drains every available record. An idle bus costs no CPU.
- **Clock (`clock.rs`).** `bpf_ktime_get_ns()` is `CLOCK_MONOTONIC`. Each batch carries `CLOCK_REALTIME - CLOCK_MONOTONIC`, measured between two monotonic reads (tightest of five tries), so the store can convert kernel time to NTP-synced wall time while NTP slews.
- **Adaptive load shedding (`shed.rs`).** Below 75% ring fill every frame is forwarded. Above it, non-critical CAN ids switch to delta compression: a frame goes out only if its payload changed or 100 ms passed since the last forwarded copy (the keepalive keeps the twin's CAN timeout rules from firing falsely). Drops, security alerts, RTR/error frames and configured critical ids are never shed. Normal mode returns below 50% (hysteresis). A rate trigger (`shed_above_rate_hz`, for example 5,000) is available as an option.
- **Batches and agent stats markers (`pipeline.rs`).** Batches close at 512 events or 20 ms. A synthetic `kind = 4` event carries cumulative kernel losses, shed frames, WAL drops and the gateway's CPU architecture, so the twin can tell an explained sequence gap (shedding) from real loss and can name syscalls. By default every batch ends with one; with `batch.marker_every_ms` (250 ms for MQTT-SN) it is sent whenever a counter moves and otherwise at that interval.
- **Flash-safe WAL (`wal.rs`).** A bounded ring (default 256 x 64 KiB = 16 MiB) of segments that are preallocated when created and written with large positional writes, so steady-state writes never change file sizes. Writes are flushed at 32 KiB or after 1 s (configurable, or point the directory at tmpfs). Each record has a CRC; a torn tail after power loss is ignored on restart. When the ring is full the oldest unsent segment is recycled and its events are counted and reported. Batch ids stay strictly increasing across restarts, and the acknowledged position is persisted before acknowledged segments are deleted.
- **Uplink (`uplink.rs`, `mqttsn.rs`).** Before each send, a batch read from the WAL is stamped with its send time and the id of the batch sent before it, then signed. WebSocket keeps 16 batches in flight over one TCP connection. MQTT-SN sends one QoS 1 PUBLISH per batch, 64 in flight; when the oldest is not acknowledged within `mqttsn_retry_ms` (default 500 ms) only that one is sent again, because the store holds the batches that overtook it and its next acknowledgement covers them. Both reconnect with exponential backoff from 250 ms to 30 s and never lose or reorder a batch: the WAL is advanced only by acknowledgements.
- **Epochs.** Every probe load increments a persisted epoch, because reloading the probes restarts the sequence counter and a reboot restarts kernel time.

Configuration is a TOML file; see the commented `deploy/agent.toml`. Syscalls in policies can be given by name (resolved for the gateway's own architecture) or by number, and `connect_allow` takes IPv4 and IPv6 addresses.

## Layer 3: event store

Source: `crates/edge-store/src/`.

- **Log (`log.rs`).** A segmented append-only log per gateway of fixed 104-byte records (epoch + event + CRC32). Event indices are global and never change; segments are named after their first index. The live segment is a plain file with records at fixed offsets, so appends, random access and binary search by key need no separate index. Every 262,144 events the segment is sealed and later packed with LZ4 (see [Retention and compaction](#retention-and-compaction)). A torn or corrupt tail is truncated on open.
- **Ordering (`partition.rs`).** The total order is `(epoch, timestamp_ns, seq_id)`. Ring-buffer output is only roughly ordered by time across CPUs, so events wait in a reorder window (50 ms of kernel time by default) before they are committed. Events that arrive after their slot has been committed are kept in `late.log` and counted, never silently dropped.
- **Exactly once, in order, on any transport.** A batch whose id is at or below the last applied id is a retransmission: it is acknowledged and ignored. A batch whose predecessor (`prev_batch_id`) has not been applied yet overtook it on the network: it is held in memory, unacknowledged, and applied as soon as the predecessor arrives. Acknowledgements are cumulative. Accepted events are written to a journal before the acknowledgement, so a crash while events are still inside the reorder window loses nothing.
- **Snapshots (`snapshots.rs`).** A snapshot builder follows the log head and writes the full twin state every 10,000 events or 30 s of kernel time, whichever comes first (written atomically, checksummed). Because the policy uses event time, snapshot positions are themselves deterministic. Snapshots carry a format tag; after an upgrade that changes the twin's state, the store discards old snapshots and rebuilds them from the log at start-up.
- **Alert index.** Every alert the head raises is appended to `alerts.jsonl` next to the log, so the UI can mark the whole recording, not only the recent alerts held in the twin state. On start-up the alerts of the replayed log tail are raised again and the file is rewritten to match.
- **MQTT-SN endpoint (`mqttsn.rs`).** With `--mqttsn-listen` the store speaks MQTT-SN v1.2 itself (CONNECT, REGISTER, PUBLISH QoS 1, PINGREQ, DISCONNECT) for the topic `edge/<gateway id>/batches`, and sends PUBACK only once a batch is durably applied. Batches that arrive before their predecessor are answered with "rejected: congestion"; refused batches (bad signature) with "not supported". With `--mqttsn-dtls-listen` the same protocol runs inside DTLS 1.2, one task per session; only a ClientHello creates a session.
- **Sign-in (`auth.rs`).** With `--auth`, users (Argon2id), API tokens (SHA-256) and roles from a TOML file that is re-read on change; HMAC-signed session cookies keyed from `<data>/auth.key`.

### HTTP and WebSocket API

| Method and path | Purpose |
|---|---|
| `GET /ingest` (WebSocket) | Agent ingest: binary batch frames in, `{"ack": <batch_id>, "duplicate": bool}` text frames out |
| `POST /api/ingest` | Same as above, one batch per request (401 for a bad signature, 409 when out of order) |
| `GET /api/gateways` | Gateways with event counts, first stored index, pending reorder events, losses, last batch, disk use and retention |
| `GET /api/fleet` | Every gateway's health (`ok`, `degraded`, `stale`, `offline`) with the reasons, events per second and the last 60 s of rate, loss counters, drops per interface, conditions the twin currently flags, the last alert, disk use and over-the-air state |
| `GET /api/gateways/{gw}/state?index=N` or `?epoch=E&t=NS` | Twin state at a log index or kernel timestamp, with seek statistics |
| `GET /api/gateways/{gw}/timeline` | Cumulative counters per snapshot, every alert raised over the log (`marks`, newest 2,000) and the gateway's architecture (drives the timeline) |
| `GET /api/gateways/{gw}/events?from=N&limit=M` | Raw decoded events, with syscall names and `connect()` destinations |
| `GET /api/gateways/{gw}/explain?index=N&tag=T` | Root-cause hint for the alert raised at event `N`: where its episode began, the linked alerts and the context |
| `POST /api/gateways/{gw}/counterfactual` | `{from, to, warmup, rules}`: replay a range under production and candidate rules; returns both alert lists and the differences |
| `GET /api/syscalls/{arch}` | Syscall number to name for `x86_64` or `aarch64` |
| `GET /api/rules`, `GET /api/metrics` | Production rules; twin sync latency (p50, p99, max) |
| `GET /api/notify`, `POST /api/notify/test` | Notification sinks and their counters; send a test notification |
| `GET /api/ota` | Published over-the-air bundles and the latest report of every gateway |
| `GET /api/ota/{gw}/manifest`, `GET /api/ota/files/{version}/{file}`, `POST /api/ota/{gw}/status` | Used by agents: the newest signed bundle, its files, and the signed status report |
| `GET /login`, `POST /login`, `POST /logout`, `GET /api/me` | Sign-in form, sign-in and sign-out, the signed-in user and role (with `--auth`) |
| `GET /metrics` | Prometheus metrics |
| `GET /` | Web UI |

With `--auth`, every route except agent ingest, the agent side of over-the-air updates and the sign-in itself needs a session cookie or `Authorization: Bearer <token>`; without credentials the API answers 401 and the UI redirects to `/login`.

Request parameters, response fields and examples for every route are in the [HTTP API reference](docs/book/src/api.md).

## Layer 4: digital twin

Source: `crates/edge-twin/src/`.

The twin is the transition function `S_t = f(S_{t-1}, E_t)` in `engine.rs`. `Twin::apply` reads only the state, the event, the DBC and the rules: no clock, no I/O, no randomness, and only ordered containers, so two replays of the same log produce byte-identical states on any machine (checked by a 64-bit digest in the tests and the benchmark).

**State (`state.rs`).** Last frame, count and inter-arrival period per interface and CAN id; decoded signal values (`Message.Signal`) through the DBC, with their value-table label; per-interface drop counters by reason and protocol; processes and outbound connections seen in security events; sequence tracking; the gateway's architecture and agent loss counters; and the rule-dependent part (alert history and detector windows) kept separately in `Derived`.

**DBC decoding (`dbc.rs`).** `BO_`/`SG_` with Intel and Motorola byte order, signed values, factor and offset, ranges, units, multiplexed signals (`M`/`mN`), and `VAL_` value descriptions, so `EngineData.Gear` shows as "Drive" rather than 3. Extended ids use the DBC convention of bit 31 set.

**Syscall names (`syscalls.rs`).** Syscall numbers differ between x86_64 and aarch64. The agent reports its architecture in the stats markers and the twin records it, so the API and the UI show `execve (59)` on an x86_64 gateway and `execve (221)` on an arm64 one.

**Rules (`Rules`, loaded from JSON, sample in `deploy/twin/rules.json`).** Fixed-limit rules: drop bursts per interface (N drops in a sliding window), signal ranges (explicit limits or DBC ranges), CAN id timeouts, syscall alerts with an accept list, unexplained sequence gaps, and ring-buffer losses. A flagged signal is re-armed only after it has been back inside its range for `signal_rearm_ns` (1 s), so good and bad frames interleaving, as with a spoofer on the bus, raise one alert per episode. The learned-baseline detectors are described below.

**Seeking (`replay.rs`).** A snapshot at index `n` is the state after events `[0, n)`. To show time `T`, the replayer finds `n` = number of events with key `<= T` (binary search), loads the nearest snapshot at or before `n`, and applies the remaining events. A scrubbing cursor continues forward from its current position when that is closer than reloading. Worst case is one snapshot decode plus fewer than 10,000 events.

**Counterfactual replay.** `counterfactual()` replays a log range under the production rules and under candidate rules side by side and returns both alert lists plus the alerts raised only by one of them. Snapshots contain production detector state, so both runs start from the snapshot's rule-independent state with cold detectors; a warm-up range lets windowed detectors fill before the compared range begins. The UI shows the two runs next to each other on aligned timelines (hovering one draws a guide line on both), lists every alert of each run with the ones the other run did not raise highlighted, and totals the change per alert type. Preset buttons apply common edits (accept `execve`, tighten the coolant limit, raise the drop-burst threshold, turn off the learned detectors) to the rules being edited.

## Anomaly detection

Fixed limits need someone to know the limits. The `anomaly` section of the rules adds detectors that learn what is normal for each gateway from its own traffic and flag large departures. They are part of the deterministic transition function like every other rule: integer bucket boundaries in kernel time, IEEE-754 arithmetic only (add, multiply, divide, square root), ordered maps, so replays and counterfactual runs give identical results on any machine.

| Detector | Learns | Flags | Alert |
|---|---|---|---|
| Signal value | Running mean and standard deviation of every decoded numeric signal (an exact mean for the first `signal_memory` samples, then an exponentially weighted one) | A value more than `signal_z` (6) standard deviations from the mean, once the signal has been watched for `signal_warmup` samples and `signal_warmup_ns` (10 s) | `SignalAnomaly` |
| CAN frame rate | Frames per CAN id per `rate_window_ns` (1 s) bucket | More than `can_rate_factor` (2) times the usual count in a bucket (flooding, frame injection) or less than the usual count divided by it (an id going quiet), for ids that usually send at least `can_min_frames` (50) per bucket | `CanRate` |
| Drop rate | Kernel drops per interface per bucket, counting quiet buckets as zero | More than the usual count plus `drop_z` (6) standard deviations, and at least `drop_min` (20) | `DropSpike` |
| Correlated signals | For every message with three or more numeric signals of the same unit (the four wheel speeds), each signal's usual distance from the median of the others | A distance more than `correlation_z` (6) standard deviations from usual (floor: 0.4% of the DBC range) | `CorrelationBreak` |

A stuck sensor keeps reporting a plausible value, inside its range and its usual spread, so neither a fixed limit nor the per-signal baseline sees it; only its relation to its peers changes. The groups come from the DBC alone (same message, same unit), the median keeps one broken sensor from dragging its peers' reference along, and a constant offset (a slightly smaller tyre) is learned rather than flagged. The alert reads `Signals disagree: WheelSpeeds.RR = 34.0, its peers (FL, FR, RL) say 40.1 +- 1.00 (6.0 sigma)`.

Details that keep false alarms down: signals with `VAL_` descriptions (gears, modes) and multiplexer selectors are not judged; a lower bound on the standard deviation (`min_std_fraction`, 1% of the DBC range) keeps a nearly constant signal from alerting on a tiny step; anomalous samples and buckets are not learned, so a fault does not become the new normal; partial buckets (start of an epoch, first appearance of an id) are not learned; time-based state is reset at an epoch change.

The simulator's scripted incident exercises all of them. In `tests/replay.rs` (30 s at 10,000 events/s), the coolant temperature, normally 85 degC plus or minus 1, is flagged at about 95 degC, about 1.5 s before the fixed DBC limit of 110 degC fires; spoofed `EngineData` frames are flagged both as flooding (the spoofer adds 10,000 frames a second to the usual 4,000) and by their 7,900 rpm value; the wheel-speed id going silent is flagged at the end of its first silent second; a 400-drop burst is flagged within milliseconds; and when the rear-right wheel sensor sticks while the vehicle speed keeps sweeping between 30 and 50 km/h, only the correlation detector notices, within a second, and only for that wheel. The test also checks that nothing else is flagged and that each episode raises exactly one alert.

On the timeline the alerts sit in five lanes (security, signals, CAN bus, drops, data loss); fixed-rule alerts are drawn as bars and learned-baseline anomalies as diamonds.

## Root-cause hints

An alert fires when a limit is crossed, which is rarely when the trouble began. Every alert therefore carries the onset of its episode, tracked by the deterministic transition function: the first sample of a signal's excursion (more than 2 standard deviations from its learned mean), the frame at which a CAN id's count ran ahead of its usual pace, the last frame before a silence, the first drop of a burst, the first security event of a process. To explain an alert, the twin (`explain.rs`) chains it backwards with related alerts (same signal, CAN id, interface or process; a signal and its CAN id when their episodes began within a second) and reports the earliest onset in the chain as the probable origin, plus the alerts on other subjects that began shortly before as context.

In the scripted incident this traces the coolant alert at 110 degC back to the first unusual sample 2.2 s earlier, the flooding alert to the first spoofed frame, the denied `connect()` to the `execve` of the same process, and the drop burst to its first drop. In the UI, clicking any alert opens the panel below with a button that moves the cursor to the onset; `GET /api/gateways/{gw}/explain` returns the same as JSON, and every notification carries it. Links of the form `/#twin/<gateway>/<index>/<tag>` open a gateway's twin at an alert with its hint. Details: [docs/book/src/root-cause.md](docs/book/src/root-cause.md).

The coolant temperature crossed its 110 degC limit at event 3,040,415; the hint traces the episode back 2.2 s to the first sample that left the usual band, which had already raised the learned-baseline anomaly, and lists the alerts on other subjects in the 10 s before:

![Root-cause hint for the coolant alert](docs/screenshots/12-root-cause-hint.png)

## Retention and compaction

The log of each gateway is a chain of segments of 262,144 events (`--segment-events`). The live segment is plain; sealed segments are packed in the background into independent blocks of 4,096 records, byte-shuffled and LZ4-compressed, with a footer index, so a seek decompresses one block. That takes the log from 104 to about 9 bytes per event; seeks over 1M events stay at p99 9.1 ms.

With `--retain-bytes 20G` (a per-gateway budget covering log, snapshots, alert index and late events) and/or `--retain-for 90d`, a maintenance task (every `--maintain-secs`, 10 s) removes the oldest sealed segments. Before anything is deleted, the twin state at the new first event is written as a snapshot and the new base is recorded durably, so the state at every remaining event and every later alert are exactly what they were, and a crash mid-way is finished on the next start. Indices stay global: the API reports `first_index`, clamps earlier requests to it, and the UI's timeline starts at the oldest kept event. A single-file log from an older version is split into segments on first start. Details: [docs/book/src/retention.md](docs/book/src/retention.md).

## Alert notifications

`edge-store --alerts alerts.toml` sends every alert the production rules raise on live data to Slack (incoming webhook), any HTTP endpoint (JSON, signed with HMAC-SHA256 in `X-Edge-Twin-Signature` when a secret is set) or email over SMTP (STARTTLS or TLS). Each notification has a plain-text description, the root-cause hint ("Probably began 2.2 s earlier at event #3,033,739: EngineData.CoolantTemp first moved away from its usual values.") and a link into the twin. Sinks can filter by alert tag and gateway and have their own rate limit, and repeats of the same alert within `repeat_after_secs` are folded into the next notification. Secrets can come from the environment (`${SLACK_WEBHOOK_URL}`). Alerts re-raised while the store replays its log after a restart are not sent again.

Notifications a sink cannot take wait in a per-sink outbox on disk (`<data>/outbox/<sink>/`, one file each) and are retried oldest first with a growing delay (from `retry_delay_ms` up to `max_retry_delay_secs`), so a Slack outage or a restart of the store loses nothing; they are given up only after `keep_undelivered_hours` (24) or beyond `max_queued` (10,000) per sink. `/api/notify` and `/metrics` show how many wait and for how long.

```toml
public_url = "https://twin.example.com"
repeat_after_secs = 300

[[sink]]
name = "ops-slack"
kind = "slack"
url = "${SLACK_WEBHOOK_URL}"
exclude_tags = ["syscall"]

[[sink]]
name = "incident-webhook"
kind = "webhook"
url = "https://ops.example.com/hooks/edge-twin"
secret = "${EDGE_WEBHOOK_SECRET}"
```

`POST /api/notify/test` sends a test to every sink and `GET /api/notify` shows each sink's counters. The full sample with email is `deploy/alerts.example.toml`; details and the JSON format in [docs/book/src/alerting.md](docs/book/src/alerting.md).

## Over-the-air updates of probes and rules

Syscall allowlists, `connect()` allowlists and critical CAN ids change more often than firmware. Bundles of rules and compiled probe objects are signed offline with an Ed25519 key (`edge-ota`), served by the store from `--ota-dir`, and applied by every agent that pins the public key:

```sh
edge-ota keygen --out ota                       # ota.key stays offline, ota.pub goes into agent.toml [ota]
edge-ota publish --key ota.key --dir /var/lib/edge-store/ota --rules rules.toml --notes "allow epoll_pwait"
edge-ota publish --key ota.key --dir /var/lib/edge-store/ota \
    --probes x86_64=probes-x86_64.o --probes aarch64=probes-aarch64.o --gateway 00c0ffee00000002
```

An agent applies a bundle only if the signature verifies against its pinned key, the version is newer than the one it runs, the bundle is meant for it, and every file matches the SHA-256 in the signed manifest; so a compromised store cannot push anything. Rules are written into the running probes' maps (new entries first, then removals) with no reload. New probes are attached next to the old ones, the old ring buffer is drained, and the agent switches to a new epoch; if the new probes deliver no events within `health_secs` the previous ones come back and the update is reported as rolled back. Applied bundles survive agent restarts. Every agent reports each attempt to the store, signed with its token; `GET /api/ota` and the fleet view show who runs what. CI exercises it on a real kernel (`scripts/kernel-ota-test.sh`) and across the Docker demo. Details: [docs/book/src/ota.md](docs/book/src/ota.md).

## Fleet view

The **Fleet** tab of the UI (`/#fleet`, data from `GET /api/fleet`) shows one card per gateway, refreshed every second:

- **Health.** `offline` when nothing arrived for 60 s, `stale` after 10 s, `degraded` when the gateway is losing data (kernel ring-buffer losses, load shedding, WAL overflow or unexplained sequence gaps in the current run), otherwise `ok`, with the reasons spelled out.
- **Rate.** Events per second over the last 10 s and a 60 s sparkline.
- **Counters.** Events stored, kernel losses, shed events, WAL drops, unexplained sequence gaps, late events, duplicate batches and total alerts.
- **Kernel drops** per interface with the most frequent drop reason and the usual drop rate learned by the anomaly detector.
- **Active now**: what the twin currently flags (signals out of range or anomalous, CAN ids silent, flooding or quiet, drop bursts), and the last alert.
- **Disk** use against the gateway's budget and how many of its oldest events retention retired, and the **over-the-air update** it runs.

Clicking a card opens that gateway's twin. The event counts, losses, alert totals and freshness are also exported to Prometheus for alerting (see below).

## Monitoring with Prometheus

`GET /metrics` on the store exposes, among others:

| Metric | Meaning |
|---|---|
| `edge_store_batches_total` | Batches applied or acknowledged as retransmissions |
| `edge_store_rejected_batches_total{reason="auth"\|"decode"}` | Batches refused (bad or missing signature, unknown gateway, corrupt) |
| `edge_store_out_of_order_batches_total` | Batches held until their predecessor arrived |
| `edge_store_sync_latency_seconds{quantile="0.5"\|"0.99"\|"1"}` | Agent send to store apply latency |
| `edge_gateway_events_total{gateway}` | Events committed per gateway |
| `edge_gateway_kernel_lost_events{gateway}`, `edge_gateway_shed_events{gateway}` | Losses reported by the agent for the current epoch |
| `edge_gateway_alerts_total{gateway}` | Alerts raised under the production rules |
| `edge_gateway_last_event_timestamp_seconds{gateway}` | Freshness: alert when `time() - this` grows |
| `edge_gateway_disk_bytes{gateway}`, `edge_gateway_disk_budget_bytes{gateway}` | Bytes on disk and the per-gateway budget |
| `edge_gateway_first_retained_index{gateway}`, `edge_gateway_retention_dropped_events_total{gateway}` | Retention: first stored index, events removed |
| `edge_gateway_packed_saved_bytes_total{gateway}` | Bytes saved by LZ4 packing |
| `edge_store_notifications_total{sink,kind,result}` | Notifications sent, given up, rate limited or dropped per sink |
| `edge_store_notifications_pending{sink,kind}`, `edge_store_notifications_oldest_pending_seconds{sink,kind}` | Notifications waiting in a sink's outbox, and the age of the oldest |

A useful first alert is `time() - edge_gateway_last_event_timestamp_seconds > 60` (a gateway stopped reporting), and `increase(edge_gateway_kernel_lost_events[5m]) > 0` (the ring buffer is too small for the load). The [Prometheus page](docs/book/src/prometheus.md) of the documentation lists every metric with a set of alert rules.

## Documentation

The documentation site is an [mdBook](https://rust-lang.github.io/mdBook/) in `docs/book`, readable directly on GitHub starting from [docs/book/src/SUMMARY.md](docs/book/src/SUMMARY.md):

| Part | Pages |
|---|---|
| Getting started | [Quick start](docs/book/src/quickstart.md), [a tour of the UI](docs/book/src/tour.md), [running on a real gateway](docs/book/src/gateway.md), [release builds](docs/book/src/release.md) |
| Architecture | [Overview](docs/book/src/architecture.md), [event record and wire format](docs/book/src/event-record.md), [kernel probes](docs/book/src/probes.md), [edge agent](docs/book/src/agent.md), [event store](docs/book/src/store.md), [digital twin](docs/book/src/twin.md), [anomaly detection](docs/book/src/anomaly.md), [root-cause hints](docs/book/src/root-cause.md) |
| Operations | [Configuration](docs/book/src/configuration.md), [security](docs/book/src/security.md), [retention](docs/book/src/retention.md), [alert notifications](docs/book/src/alerting.md), [over-the-air updates](docs/book/src/ota.md), [fleet view](docs/book/src/fleet.md), [Prometheus](docs/book/src/prometheus.md) |
| Reference | [HTTP API](docs/book/src/api.md), [command-line tools](docs/book/src/cli.md), [Rust API](docs/book/src/rustdoc.md), [benchmarks](docs/book/src/benchmarks.md), [design decisions](docs/book/src/design.md), [limitations](docs/book/src/limitations.md), [development and CI](docs/book/src/development.md) |

`scripts/build-docs.sh` builds the site with the workspace rustdoc under `api/` and checks every internal link; CI does the same on every push (job `docs`) and uploads the result as the `github-pages` artifact. Once the repository is public and GitHub Pages is enabled with GitHub Actions as its source, the `pages` job publishes it from `main`.

## Screenshots

All screenshots were taken from this code: the simulated gateways `00c0ffee00000002` (WebSocket) and `00c0ffee00000003` (MQTT-SN), gateway `00c0ffee000000aa` whose events came from the real kernel probes on Linux 6.18, and the kernel test on the GitHub runner.

**Fleet view.** Five gateways: two streaming normally, one whose ring buffer runs nearly full (degraded: kernel losses and load shedding), and two that stopped sending.

![Fleet view](docs/screenshots/09-fleet-dashboard.png)

**Fleet view with retention and over-the-air updates.** Each card shows the disk the gateway uses against its 1 GB budget and how many of its oldest events retention retired, and the two live gateways report probe bundle v2 applied (with the new epoch).

![Fleet view with disk use and over-the-air state](docs/screenshots/13-fleet-disk-and-ota.png)


**Live head.** The timeline at the top marks every alert in the recording by lane (bars for fixed rules, diamonds for learned anomalies). Below: signals decoded through the DBC (with value-table labels such as "Neutral" and "Cell voltages"), the alerts raised up to the cursor, CAN ids with periods, drops by reason, processes and denied connections, and the events just before the cursor. The header shows the twin sync latency.

![Live head](docs/screenshots/01-twin-live-head.png)

**An alert marker.** Hovering a marker shows what it was: here the learned baseline flags the coolant temperature at 95 degC (6.6 standard deviations above its usual 85 degC), well before the fixed limit of 110 degC.

![Alert marker on the timeline](docs/screenshots/10-timeline-alert-markers.png)

**Scrubbed back to the moment wheel-speed id 0x1A0 went silent.** The state is rebuilt from the nearest snapshot plus deltas; the readout shows how.

![Scrubbed to the CAN silence](docs/screenshots/02-scrubbed-to-can-silence.png)

**Scrubbed to the intrusion.** `can-bridge` calls `execve` and connects to 203.0.113.7:4444 while the coolant temperature is climbing.

![Scrubbed to the intrusion](docs/screenshots/03-scrubbed-to-intrusion.png)

**Counterfactual replay, side by side.** The recorded incident replayed under production rules (left) and with three preset edits (right): `execve` accepted, drop-burst threshold raised to 1,000, coolant limit lowered to 95 degC. Shaded bands and rows mark alerts only one side raised: the edit drops the `execve` and drop-burst alerts and raises the coolant alert earlier (event 1,048,112 instead of 1,052,654). The table totals the change per alert type.

![Counterfactual replay side by side](docs/screenshots/04-counterfactual-side-by-side.png)

**Events from the real kernel (Linux 6.18).** Drops captured by `kfree_skb` (reason 3 is `NO_SOCKET` on this kernel), syscall alerts from `sys_enter` with their names, and denied `connect()` calls to an IPv4 and an IPv6 address.

![Real kernel capture](docs/screenshots/05-real-kernel-capture.png)

**The agent loading the probes on Linux 6.18**, with the `sk_buff` layout it resolved from BTF.

![Agent loading probes](docs/screenshots/06-agent-loading-probes-kernel-6.18.png)

**Tests and benchmarks.**

![Tests and benchmarks](docs/screenshots/07-tests-and-benchmarks.png)

**CPU overhead in CI.** `scripts/bench-overhead.sh` on a GitHub runner: 10,000 CAN frames/s on `vcan0` for 30 s, measuring the agent's CPU time and the kernel's own run-time statistics for every attached BPF program.

![Overhead benchmark in CI](docs/screenshots/11-overhead-benchmark-ci.png)

**CAN capture on a real kernel in CI.** `scripts/kernel-test.sh` on a GitHub runner (Linux 7.0): the probes attach to `vcan0`, and every frame sent with `cansend` and `cangen` reaches the twin with the right id, flags and data.

![Kernel test in CI](docs/screenshots/08-kernel-ci-can-capture.png)

**A sensor that stops agreeing with its peers.** The rear-right wheel speed sensor sticks while the vehicle keeps changing speed. Its value is still plausible, so only the correlation detector flags it ("Signals disagree"), and the root-cause hint places the start 647 ms earlier, where it first drifted from the other three wheels. The gateway streams over MQTT-SN inside DTLS.

![Stuck wheel sensor caught by the correlation detector](docs/screenshots/15-stuck-wheel-correlation.png)

**Sign-in.** With `--auth`, the UI and the API need a user or an API token; the signed-in user and role show in the header with a sign-out button.

![Sign-in page](docs/screenshots/14-sign-in.png)

## Validation and benchmarks

| Metric | Target | Measured here | How |
|---|---|---|---|
| Time-travel seek speed | < 150 ms to any timestamp in a 1M-event trace | In memory: p50 2.4 ms, p99 5.2 ms, max 5.5 ms. On-disk store, plain segments: p50 2.75 ms, p99 5.89 ms, max 7.37 ms; LZ4-packed segments: p50 4.38 ms, p99 9.14 ms, max 10.40 ms | `cargo run --release -p edge-twin --example seek_bench`; `cargo run --release -p edge-store --example seek_bench_file` (500 random timestamps, cold cursor each time, snapshot every 10,000 events; build VM with other work running) |
| Determinism | Snapshot path equals full replay | Equal digests at 40 random points and at the end of a 1M-event trace | `tests/replay.rs`, `seek_bench` |
| Replay throughput | n/a | 2.0 M events/s from genesis, with the learned detectors on | `seek_bench` |
| Event drop rate | 0% ring-buffer drops under burst | 0 reserve failures and contiguous sequence ids, including 4,000 CAN frames and drop bursts in CI | `STATS` map, twin `KernelLoss` and `SequenceGap` alerts, `scripts/kernel-test.sh` |
| Delivery | Exactly once, in order | Exactly once and in order over WebSocket with a mid-stream cut, and over MQTT-SN with 5% loss each way plus reordering | `crates/edge-agent/tests/partition.rs` |
| Twin sync latency | < 50 ms p99 LAN, < 250 ms LTE | Under 1 ms p99 on loopback with an idle host | `GET /api/metrics`; LAN and LTE need the real network |
| Gateway CPU overhead | < 3% of one core at 10,000 frames/s | 1.31% to 2.39% of one core on GitHub runners (x86_64, Linux 7.0), varying between runs with the runner's CPU: agent 0.96% to 1.66%, BPF programs 0.34% to 0.73% (137 to 294 ns per run). Not yet measured on a CM4 or i.MX8, whose cores are slower | `scripts/bench-overhead.sh` (CI job `overhead`, fails above 3%): agent CPU from `/proc/<pid>/stat`, BPF run time from the kernel's statistics with `kernel.bpf_stats_enabled=1`. `scripts/bench-cpu.sh` does the same with `pidstat` and `bpftool` on a board where the agent already runs |
| Storage | n/a | 104 bytes per event live, about 9 bytes per event packed, about 120 ms to pack a 262,144-event segment | `seek_bench_file`, `log.rs` tests |
| Root-cause hints | Point at where each fault began | All five scripted faults traced to their start | `tests/replay.rs::root_cause_hints_point_at_where_each_story_began` |
| Anomaly detection | Catch faults without hand-set limits, no false alarms | All four scripted faults caught once each, nothing else flagged (30 s, 300,000 events) | `tests/replay.rs::learned_baselines_catch_what_fixed_limits_miss` |

## Design decisions and deviations from the original design

- **Field order of `TelemetryEvent`.** The original sketch placed `kind: u8` before `ifindex: u32`, which leaves 3 bytes of implicit padding (and 6 more at the end). Uninitialised padding leaks stale bytes and makes byte-level hashing non-deterministic, so `flags` and `payload_len` now sit next to `kind`. The struct is 96 bytes with no padding, checked at compile time.
- **Sequence counter.** A per-gateway atomic counter in eBPF needs a map; it is a one-slot array with `atomic_fetch_add`. During testing, LLVM's BPF backend lowered a Relaxed fetch-add to a plain `XADD` without `BPF_FETCH` (the returned value was garbage and every event got id 1); the probe uses SeqCst ordering, which emits a real `atomic_fetch_add`. Ids are taken after a successful reserve.
- **Epoch in the ordering key.** Kernel time restarts at reboot and the counter restarts when the probes reload, so the store orders by `(epoch, ktime_ns, seq_id)`.
- **CO-RE.** Field offsets inside `sk_buff` and `net_device` are resolved by the agent from BTF and passed through a map instead of compiler-generated CO-RE relocations.
- **Serialisation.** The WAL and the uplinks use an explicit little-endian codec rather than rkyv or FlatBuffers. Events are fixed-size plain data, so the format is just as zero-copy friendly, has no extra dependency, and is pinned down by tests.
- **MQTT-SN without a broker.** The store is its own MQTT-SN endpoint, so a PUBACK means "durably applied to the log", which is what the WAL needs before it may forget a batch. Going through a separate MQTT-SN gateway and MQTT broker would only tell the agent that the broker received it. The agent speaks standard MQTT-SN v1.2, so a broker can be put in between later if the store gains an MQTT subscriber.
- **Order across transports.** Each batch names the batch sent before it. That lets a UDP transport lose and reorder datagrams while the log stays in send order, and it still works when the WAL recycled unsent batches during a long outage (their ids are simply skipped).
- **Agent stats markers.** Load shedding intentionally creates sequence gaps. Markers let the twin distinguish them from loss; they also carry the gateway's architecture.
- **Rule-dependent state is separate.** Detector state lives in `Derived`, which counterfactual replay resets, so snapshots taken under production rules can seed a replay under different rules. This includes the learned baselines, so a counterfactual run learns them again from its warm-up range.
- **Segmented log with global indices.** Dropping a file removes a prefix of the log, and indices in snapshots, alerts and links stay valid forever.
- **Byte-shuffled LZ4.** Records are fixed-size, so storing byte `k` of every record together turns slowly changing fields into long runs; LZ4 then compresses about 11 to 1 and decompressing one 4,096-record block per seek keeps the p99 under 10 ms. Packing happens off the write path.
- **A snapshot at the retention base.** The twin is a pure function of the log, so the state at the first kept event is computed before anything is deleted; nothing downstream needs to know that history was cut.
- **Onsets in the transition function.** Tracking where each episode began inside the deterministic transition makes root-cause hints free at alert time and identical in every replay.
- **Offline signing for over-the-air bundles.** The store is the most exposed component, so it only serves bundles; the key that decides what runs in a gateway's kernel never touches it.
- **Ring-buffer wake-ups.** At high CAN rates the classifier submits frames with `BPF_RB_NO_WAKEUP` except every 256th, and the agent also drains on its 20 ms tick, so the agent wakes about 90 times a second instead of 10,000. Drops and security alerts always wake it immediately.

## Limitations and next steps

- Run on real CAN hardware (a CM4 with an MCP2518FD, an i.MX8M Plus with FlexCAN) and run `scripts/bench-overhead.sh` there; measure LTE latency with the MQTT-SN uplink.
- Build a Yocto and a Buildroot image with the provided layer and external tree.
- Correlations are learned only between signals of the same message and unit; relations across messages (wheel speed against engine speed and gear) are not modelled.
- MQTT-SN over DTLS uses a pre-shared-key suite without forward secrecy (the one webrtc-dtls offers); `wss://` has forward secrecy.
- Sign-in has users, API tokens and two roles; there is no single sign-on (OIDC) and no per-gateway access control yet.
- The store holds a gateway's lock during a seek and runs on one machine; very large fleets would want sharding across stores.
- Retention removes whole segments, so disk use moves in steps of one packed segment; a budget should be several segments large.
- Root-cause hints link alerts by subject and timing, not by a causal model of the vehicle; unrelated alerts that began shortly before are listed as context, not ruled out.
- The over-the-air probe switch has been tested on x86_64 kernels in CI, not yet on an arm64 board.
- The probe object is built per architecture because `pt_regs` layout and syscall numbers differ.

## Development

```sh
cargo test --workspace                     # 87 tests; one reads /sys/kernel/btf/vmlinux if present
cargo clippy --workspace --all-targets
scripts/build-probes.sh                    # needs nightly + rust-src + bpf-linker
cargo build --release && sudo scripts/kernel-test.sh   # loads the probes; needs vcan and can-utils
SKIP_CAN=1 sudo scripts/kernel-test.sh     # kernels without CONFIG_CAN
sudo scripts/kernel-ota-test.sh            # over-the-air rules and probe switch on the running kernel
cargo run --release -p edge-twin --example seek_bench
cargo run --release -p edge-store --example seek_bench_file
sudo scripts/bench-overhead.sh             # CPU overhead at 10,000 CAN frames/s on vcan0
scripts/build-release.sh                   # release tarballs (needs zig and cargo-zigbuild)
scripts/build-docs.sh                      # documentation site + rustdoc, link-checked (needs mdbook)
```

Toolchains: stable Rust 1.98 or newer for the workspace (aya 0.16), nightly with `rust-src` for `probes/` (pinned by `probes/rust-toolchain.toml`). GitHub Actions (`.github/workflows/ci.yml`) runs clippy, the tests and the seek benchmark (`workspace`), builds the probe object (`probes`), loads the probes into the runner's kernel and checks CAN, drop and syscall capture end to end, then over-the-air rule updates, a probe switch and a broken probe bundle (`kernel`), starts the Docker demo and checks that all three gateways stream, that the fleet API reports their health correctly, that signed alert notifications arrive and that over-the-air bundles are applied everywhere (`docker`), builds and link-checks the documentation site (`docs`), measures the gateway CPU overhead (`overhead`), and builds the release tarballs and runs the arm64 one under qemu (`release`).

## License

MIT for the workspace (see `LICENSE`). The eBPF programs in `probes/` are dual licensed MIT or GPL-2.0 and declare `Dual MIT/GPL` to the kernel, which is required for GPL-only BPF helpers such as `bpf_probe_read_kernel`.
