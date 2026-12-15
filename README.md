# eBPF Edge Gateway with a Time-Travel Digital Twin

An embedded Linux gateway that captures SocketCAN traffic, silent kernel packet drops and out-of-policy syscalls with eBPF, survives uplink outages with a flash-safe write-ahead log, and streams everything over WebSocket or MQTT-SN to an event-sourced digital twin. The twin rebuilds the gateway's state at any past instant in a few milliseconds and replays recorded incidents against modified detection rules.

Everything is Rust. The kernel probes are written with [aya](https://aya-rs.dev) (`aya-ebpf`, `no_std`) and compiled to BPF bytecode on the build host, so the gateway's root filesystem needs no LLVM, clang, libbpf or kernel headers: just one agent binary, one BPF object and a kernel built with BTF.

![The twin UI: live head, scrubbing back to an incident, jumping to an alert, counterfactual replay](docs/screenshots/twin-demo.gif)

## Contents

- [What is in the box](#what-is-in-the-box)
- [Status: what has been verified, and where](#status-what-has-been-verified-and-where)
- [Architecture](#architecture)
- [Repository layout](#repository-layout)
- [Quick start with Docker](#quick-start-with-docker)
- [Quick start without Docker](#quick-start-without-docker)
- [Running on a real gateway](#running-on-a-real-gateway)
- [Security: tokens, signed batches and TLS](#security-tokens-signed-batches-and-tls)
- [The event record](#the-event-record)
- [Layer 1: kernel probes](#layer-1-kernel-probes)
- [Layer 2: edge agent](#layer-2-edge-agent)
- [Layer 3: event store](#layer-3-event-store)
- [Layer 4: digital twin](#layer-4-digital-twin)
- [Monitoring with Prometheus](#monitoring-with-prometheus)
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
| Shared types | `crates/edge-common` | `TelemetryEvent` (96 bytes, `#[repr(C)]`, no padding) and map value types used by both kernel and user space; portable little-endian wire codec with optional HMAC signatures; the MQTT-SN packet codec; a deterministic synthetic traffic generator. |
| Edge agent | `crates/edge-agent` | Loads and attaches the probes, resolves kernel struct offsets from BTF, drains the ring buffer through Tokio `AsyncFd`, sheds load by CAN delta compression, writes batches to a bounded ring of preallocated 64 KiB WAL segments, and streams them over WebSocket (`ws://` or `wss://`) or MQTT-SN over UDP, signed with the gateway's token. Also has a `--simulate` mode. |
| Event store | `crates/edge-store` | Per-gateway append-only log with strict `(epoch, ktime_ns, seq_id)` ordering, a reorder window backed by a crash journal, exactly-once and in-order batch application on any transport, periodic twin snapshots, per-gateway tokens, TLS, an MQTT-SN endpoint, Prometheus metrics, the HTTP/WebSocket API and the web UI. |
| Digital twin | `crates/edge-twin` | Pure state machine `S_t = f(S_{t-1}, E_t)`: DBC signal decoding with value tables, interface drop counters, process and connection tracking, syscall names per architecture, rule-based alerts. Snapshot + delta seeking, scrubbing, and counterfactual replay. No clocks, no I/O. |

## Status: what has been verified, and where

| Item | Result | Where |
|---|---|---|
| Workspace tests | 55 tests, all passing (`cargo test --workspace`) | Build VM and GitHub Actions |
| Probes compile to BPF | Yes: nightly Rust + bpf-linker 0.13, BPF CPU v3. Stack: classifier 152 B, kfree_skb 32 B, sys_enter 440 B (limit 512 B) | Build VM and GitHub Actions |
| Probes pass the verifier and attach | Yes, all four programs (`can_ingress`, `can_egress`, `kfree_skb`, `sys_enter`) | Linux 6.18 (Firecracker VM) and Linux 7.0.0-1020-azure (GitHub runner) |
| SocketCAN capture | Yes, on `vcan0` in CI: standard, extended (EFF), remote (RTR) and CAN FD frames with exact ids and data, plus 2,000 `cangen` frames in each direction with none missing | Linux 7.0, job `kernel` in `.github/workflows/ci.yml` (`scripts/kernel-test.sh`) |
| `kfree_skb` capture | Yes: UDP to a closed port produces `NO_SOCKET` drops with interface, reason and IPv4 header; the twin raises a drop-burst alert | Linux 6.18 and 7.0 |
| `sys_enter` auditing | Yes: unlisted syscalls, a high-priority `execve`, denied `connect()` to 203.0.113.7:4444, to [2001:db8::7]:4444 and to IPv4-mapped [::ffff:203.0.113.8]:4444; allowlisted IPv4 and IPv6 destinations stay quiet | Linux 6.18 and 7.0 |
| Kernel sequence ids | Contiguous from 0 with no gaps (4,126 kernel events in the CI run) | Linux 6.18 and 7.0 |
| Partition tolerance, WebSocket | 30,000 events written to the WAL with the store down, store started, link cut mid-stream and resumed: every event arrives exactly once, strictly ordered, no unexplained sequence gaps | `crates/edge-agent/tests/partition.rs` |
| MQTT-SN over a bad link | 2,500 batches over a UDP relay that drops 5% of datagrams in each direction and reorders every seventh: every event arrives exactly once and in order | same file |
| TLS and tokens | `wss://` with a private CA; a gateway with the wrong token is refused and nothing is stored; with the right token everything arrives | same file |
| Docker Compose demo | Store plus a WebSocket gateway and an MQTT-SN gateway, both with signed batches | job `docker` in CI |
| Seek speed, 1M events | p99 4.4 ms in memory, p99 4.6 ms from the on-disk store (target 150 ms) | Build VM |
| Real CAN hardware, CPU overhead at 10k frames/s, LTE latency | Not measured yet: needs the target board and a CAN bus. `scripts/bench-cpu.sh` does the CPU measurement | |

## Architecture

```
 Gateway (Raspberry Pi CM4 / i.MX8M Plus / QEMU aarch64)                       Host or cloud
 ┌────────────────────────────────────────────────────────────┐             ┌─────────────────────────────────────┐
 │ kernel                                                     │             │ edge-store                          │
 │  can0 ──TC ingress/egress──► can_ingress / can_egress ─┐   │             │                                     │
 │  any skb ──tp_btf/kfree_skb──► kfree_skb ──────────────┼─► │             │  /ingest (WebSocket, TLS optional)  │
 │  syscalls ──raw_tp/sys_enter──► sys_enter ─────────────┘   │             │  udp :1884 (MQTT-SN)                │
 │   maps: EVENTS (ringbuf), SEQ, STATS, SKB_LAYOUT, POLICY,  │             │     │ token check (HMAC-SHA256)     │
 │         CONNECT_ALLOW, CONNECT_ALLOW6, ALERT_SEEN          │             │     │ in order by prev_batch_id     │
 ├─────────────────────────── EVENTS ringbuf ─────────────────┤             │     │ exactly once by batch_id      │
 │ edge-agent (Tokio)                                         │             │     ▼                               │
 │  AsyncFd drain ─► load shedder ─► batcher ─► WAL ring ─────┼─ WebSocket ►│  reorder window (+ journal)         │
 │  (epoll wakeup)   (delta compress  (+ agent   (64 KiB      │  or MQTT-SN │     │ strict (epoch, ktime, seq)    │
 │                    above 75% fill)  stats)     segments)   │  signed     │     ▼                               │
 │  BTF offset resolver, clock offset, uplink with backoff    │ ◄── acks ── │  append-only log ─► snapshotter     │
 └────────────────────────────────────────────────────────────┘             │     ▼                               │
                                                                            │  digital twin: seek, scrub,         │
                                                                            │  counterfactual replay, web UI,     │
                                                                            │  /metrics                           │
                                                                            └─────────────────────────────────────┘
```

| Layer | Runtime | Responsibility | Constraint honoured |
|---|---|---|---|
| 1. Kernel probes | `aya-ebpf`, `no_std` | Emit fixed-size events for CAN frames, drops and policy violations into one ring buffer | 512-byte stack, no heap, bounded loops only, events built in place inside the reserved ring-buffer slot |
| 2. Edge agent | Rust, aya, Tokio | Drain, stamp clock offsets, shed load, batch, persist, sign, stream | Keeps recording through network partitions; WAL is bounded and flash-friendly |
| 3. Event store | Rust, axum, rustls | Immutable per-gateway streams, snapshots, authentication | Strict monotonic order by kernel time and sequence id, exactly-once ingest on TCP and UDP |
| 4. Digital twin | Rust (pure) + web UI | Rebuild state at any instant, replay incidents against new rules | Transition function reads nothing but its inputs |

## Repository layout

```
.
├── Cargo.toml                  workspace (common, twin, store, agent)
├── Dockerfile                  store + agent image for the demo
├── docker-compose.yml          store and two simulated gateways (WebSocket, MQTT-SN)
├── probes/                     eBPF programs (separate crate: nightly + bpfel-unknown-none)
│   ├── src/main.rs
│   ├── build.rs                selects pt_regs layout / syscall numbers per target arch
│   └── .cargo/config.toml      target, build-std, bpf-linker, BPF CPU v3
├── crates/
│   ├── edge-common/            TelemetryEvent, map types, wire codec, MQTT-SN codec, synthetic traffic
│   ├── edge-agent/             agent binary: probes, BTF, shedder, WAL, uplinks (WebSocket, MQTT-SN), simulator
│   ├── edge-store/             store binary: log, partitions, snapshots, API, TLS, MQTT-SN, metrics, ui.html
│   └── edge-twin/              pure twin: DBC decoder, state, rules, syscall names, replay
├── deploy/
│   ├── agent.toml              commented agent configuration
│   ├── demo/                   tokens and agent configs for the Docker demo
│   ├── twin/gateway.dbc        sample DBC (matches the simulator)
│   ├── twin/rules.json         sample production rules
│   ├── kernel/bpf.config       Kconfig fragment for Yocto / Buildroot
│   └── systemd/                unit files for agent and store
├── scripts/                    build-probes, kernel-test, vcan setup, CAN traffic, netem, CPU benchmark
└── docs/screenshots/
```

## Quick start with Docker

```sh
docker compose up --build
```

Then open http://localhost:7070. Two simulated gateways stream into the store: `00c0ffee00000002` over WebSocket at 3,000 CAN frames/s and `00c0ffee00000003` over MQTT-SN (UDP) at 1,000 frames/s. Each signs its batches with its own token from `deploy/demo/tokens`, and the store refuses anything else. A scripted incident unfolds over the first 90 to 120 seconds: a wheel-speed id goes silent, the coolant temperature climbs, a burst of packet drops, and a compromised service runs `execve` and connects to an unknown host. Prometheus metrics are at http://localhost:7070/metrics.

In the UI, drag on the timeline, use the slider or the arrow keys (Shift for 1,000 events) to scrub; click any alert to jump to the event that raised it. The counterfactual panel at the bottom replays a range of the log under edited rules.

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

Without `--tokens` the store accepts unsigned batches from anyone and says so in its log; that is fine on a laptop. To see partition tolerance, stop the store for a while and start it again: the agents keep writing to their WALs and drain them in order once the store is back.

## Running on a real gateway

**1. Kernel.** Merge `deploy/kernel/bpf.config` into the board's kernel configuration. The important options are `CONFIG_BPF_SYSCALL`, `CONFIG_BPF_JIT` (needed on ARM64 for near-native probe speed), `CONFIG_DEBUG_INFO_BTF` (provides `/sys/kernel/btf/vmlinux`), `CONFIG_NET_CLS_BPF` and `CONFIG_CAN_VCAN`. Minimum kernel version is 5.17.

**2. Build the probes** (on the build host, not the gateway):

```sh
rustup toolchain install nightly --component rust-src
cargo install bpf-linker            # or unpack a release tarball from github.com/aya-rs/bpf-linker
scripts/build-probes.sh             # -> probes/target/bpfel-unknown-none/release/edge-probes
EDGE_BPF_TARGET_ARCH=aarch64 scripts/build-probes.sh   # for an arm64 gateway
```

**3. Build the agent** for the gateway, for example `cargo build --release --target aarch64-unknown-linux-gnu -p edge-agent` with a cross linker and C cross compiler (for the TLS library), or natively on the board.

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

**7. Impair the network** to test partition tolerance: `sudo scripts/netem.sh eth0 partition`, then `sudo scripts/netem.sh eth0 clear`.

`edge-agent --list-drop-reasons` prints the running kernel's `enum skb_drop_reason`, which is how to read the numeric reasons in the UI (the numbering differs between kernel versions).

## Security: tokens, signed batches and TLS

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

MQTT-SN traffic is authenticated and tamper-proof through the signatures, but not encrypted. The read API and the UI have no login: run the store behind a reverse proxy with authentication, or on a network only operators can reach.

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

- **Log (`log.rs`).** One append-only file per gateway of fixed 104-byte records (epoch + event + CRC32). Record `i` lives at byte `i * 104`, so random access and binary search by key need no separate index. A torn or corrupt tail is truncated on open.
- **Ordering (`partition.rs`).** The total order is `(epoch, timestamp_ns, seq_id)`. Ring-buffer output is only roughly ordered by time across CPUs, so events wait in a reorder window (50 ms of kernel time by default) before they are committed. Events that arrive after their slot has been committed are kept in `late.log` and counted, never silently dropped.
- **Exactly once, in order, on any transport.** A batch whose id is at or below the last applied id is a retransmission: it is acknowledged and ignored. A batch whose predecessor (`prev_batch_id`) has not been applied yet overtook it on the network: it is held in memory, unacknowledged, and applied as soon as the predecessor arrives. Acknowledgements are cumulative. Accepted events are written to a journal before the acknowledgement, so a crash while events are still inside the reorder window loses nothing.
- **Snapshots (`snapshots.rs`).** A snapshot builder follows the log head and writes the full twin state every 10,000 events or 30 s of kernel time, whichever comes first (written atomically, checksummed). Because the policy uses event time, snapshot positions are themselves deterministic.
- **MQTT-SN endpoint (`mqttsn.rs`).** With `--mqttsn-listen` the store speaks MQTT-SN v1.2 itself (CONNECT, REGISTER, PUBLISH QoS 1, PINGREQ, DISCONNECT) for the topic `edge/<gateway id>/batches`, and sends PUBACK only once a batch is durably applied. Batches that arrive before their predecessor are answered with "rejected: congestion"; refused batches (bad signature) with "not supported".

### HTTP and WebSocket API

| Method and path | Purpose |
|---|---|
| `GET /ingest` (WebSocket) | Agent ingest: binary batch frames in, `{"ack": <batch_id>, "duplicate": bool}` text frames out |
| `POST /api/ingest` | Same as above, one batch per request (401 for a bad signature, 409 when out of order) |
| `GET /api/gateways` | Gateways with event counts, pending reorder events, losses, last batch |
| `GET /api/gateways/{gw}/state?index=N` or `?epoch=E&t=NS` | Twin state at a log index or kernel timestamp, with seek statistics |
| `GET /api/gateways/{gw}/timeline` | Cumulative counters per snapshot, the latest alerts and the gateway's architecture (drives the timeline) |
| `GET /api/gateways/{gw}/events?from=N&limit=M` | Raw decoded events, with syscall names and `connect()` destinations |
| `POST /api/gateways/{gw}/counterfactual` | `{from, to, warmup, rules}`: replay a range under candidate rules and diff the alerts |
| `GET /api/syscalls/{arch}` | Syscall number to name for `x86_64` or `aarch64` |
| `GET /api/rules`, `GET /api/metrics` | Production rules; twin sync latency (p50, p99, max) |
| `GET /metrics` | Prometheus metrics |
| `GET /` | Web UI |

## Layer 4: digital twin

Source: `crates/edge-twin/src/`.

The twin is the transition function `S_t = f(S_{t-1}, E_t)` in `engine.rs`. `Twin::apply` reads only the state, the event, the DBC and the rules: no clock, no I/O, no randomness, and only ordered containers, so two replays of the same log produce byte-identical states on any machine (checked by a 64-bit digest in the tests and the benchmark).

**State (`state.rs`).** Last frame, count and inter-arrival period per interface and CAN id; decoded signal values (`Message.Signal`) through the DBC, with their value-table label; per-interface drop counters by reason and protocol; processes and outbound connections seen in security events; sequence tracking; the gateway's architecture and agent loss counters; and the rule-dependent part (alert history and detector windows) kept separately in `Derived`.

**DBC decoding (`dbc.rs`).** `BO_`/`SG_` with Intel and Motorola byte order, signed values, factor and offset, ranges, units, multiplexed signals (`M`/`mN`), and `VAL_` value descriptions, so `EngineData.Gear` shows as "Drive" rather than 3. Extended ids use the DBC convention of bit 31 set.

**Syscall names (`syscalls.rs`).** Syscall numbers differ between x86_64 and aarch64. The agent reports its architecture in the stats markers and the twin records it, so the API and the UI show `execve (59)` on an x86_64 gateway and `execve (221)` on an arm64 one.

**Rules (`Rules`, loaded from JSON).** Drop bursts per interface (N drops in a sliding window), signal ranges (explicit limits or DBC ranges, with hysteresis so a value hovering at the limit does not flap), CAN id timeouts, syscall alerts with an accept list, unexplained sequence gaps, and ring-buffer losses.

**Seeking (`replay.rs`).** A snapshot at index `n` is the state after events `[0, n)`. To show time `T`, the replayer finds `n` = number of events with key `<= T` (binary search), loads the nearest snapshot at or before `n`, and applies the remaining events. A scrubbing cursor continues forward from its current position when that is closer than reloading. Worst case is one snapshot decode plus fewer than 10,000 events.

**Counterfactual replay.** `counterfactual()` replays a log range under the production rules and under candidate rules side by side and reports alerts raised only by one of them. Snapshots contain production detector state, so both runs start from the snapshot's rule-independent state with cold detectors; a warm-up range lets windowed detectors fill before the compared range begins.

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

A useful first alert is `time() - edge_gateway_last_event_timestamp_seconds > 60` (a gateway stopped reporting), and `increase(edge_gateway_kernel_lost_events[5m]) > 0` (the ring buffer is too small for the load).

## Screenshots

All screenshots were taken from this code: the simulated gateways `00c0ffee00000002` (WebSocket) and `00c0ffee00000003` (MQTT-SN), gateway `00c0ffee000000aa` whose events came from the real kernel probes on Linux 6.18, and the kernel test on the GitHub runner.

**Live head.** Signals decoded through the DBC (with value-table labels such as "Neutral" and "Pack current"), CAN ids with periods, drops by reason, processes and denied connections, and the events just before the cursor. The header shows the twin sync latency.

![Live head](docs/screenshots/01-twin-live-head.png)

**Scrubbed back to the moment wheel-speed id 0x1A0 went silent.** The state is rebuilt from the nearest snapshot plus deltas; the readout shows how.

![Scrubbed to the CAN timeout](docs/screenshots/02-scrubbed-to-can-timeout.png)

**Scrubbed to the intrusion.** `can-bridge` calls `execve` and connects to 203.0.113.7:4444 while the coolant temperature is climbing.

![Scrubbed to the intrusion](docs/screenshots/03-scrubbed-to-intrusion.png)

**Counterfactual replay.** The recorded incident replayed with edited rules: `execve` accepted, drop-burst threshold raised to 1,000, coolant limit lowered to 95 degC. The left column shows what production flagged that the edit would miss; the right shows what the edit would flag instead, and how much earlier.

![Counterfactual replay](docs/screenshots/04-counterfactual-replay.png)

**Events from the real kernel (Linux 6.18).** Drops captured by `kfree_skb` (reason 3 is `NO_SOCKET` on this kernel), syscall alerts from `sys_enter` with their names, and denied `connect()` calls to an IPv4 and an IPv6 address.

![Real kernel capture](docs/screenshots/05-real-kernel-capture.png)

**The agent loading the probes on Linux 6.18**, with the `sk_buff` layout it resolved from BTF.

![Agent loading probes](docs/screenshots/06-agent-loading-probes-kernel-6.18.png)

**Tests and benchmarks.**

![Tests and benchmarks](docs/screenshots/07-tests-and-benchmarks.png)

**CAN capture on a real kernel in CI.** `scripts/kernel-test.sh` on a GitHub runner (Linux 7.0): the probes attach to `vcan0`, and every frame sent with `cansend` and `cangen` reaches the twin with the right id, flags and data.

![Kernel test in CI](docs/screenshots/08-kernel-ci-can-capture.png)

## Validation and benchmarks

| Metric | Target | Measured here | How |
|---|---|---|---|
| Time-travel seek speed | < 150 ms to any timestamp in a 1M-event trace | In memory: p50 2.1 ms, p99 4.4 ms, max 5.5 ms. On-disk store: p50 2.3 ms, p99 4.6 ms, max 6.6 ms | `cargo run --release -p edge-twin --example seek_bench`; `cargo run --release -p edge-store --example seek_bench_file` (500 random timestamps, cold cursor each time, snapshot every 10,000 events; build VM with other work running) |
| Determinism | Snapshot path equals full replay | Equal digests at 40 random points and at the end of a 1M-event trace | `tests/replay.rs`, `seek_bench` |
| Replay throughput | n/a | 2.5 M events/s from genesis | `seek_bench` |
| Event drop rate | 0% ring-buffer drops under burst | 0 reserve failures and contiguous sequence ids, including 4,000 CAN frames and drop bursts in CI | `STATS` map, twin `KernelLoss` and `SequenceGap` alerts, `scripts/kernel-test.sh` |
| Delivery | Exactly once, in order | Exactly once and in order over WebSocket with a mid-stream cut, and over MQTT-SN with 5% loss each way plus reordering | `crates/edge-agent/tests/partition.rs` |
| Twin sync latency | < 50 ms p99 LAN, < 250 ms LTE | Under 1 ms p99 on loopback with an idle host | `GET /api/metrics`; LAN and LTE need the real network |
| Gateway CPU overhead | < 3% of one core at 10,000 frames/s | Not measured yet (needs the board) | `scripts/bench-cpu.sh`: `pidstat` for the agent plus `bpftool` run-time per program with `kernel.bpf_stats_enabled=1` |

## Design decisions and deviations from the original design

- **Field order of `TelemetryEvent`.** The original sketch placed `kind: u8` before `ifindex: u32`, which leaves 3 bytes of implicit padding (and 6 more at the end). Uninitialised padding leaks stale bytes and makes byte-level hashing non-deterministic, so `flags` and `payload_len` now sit next to `kind`. The struct is 96 bytes with no padding, checked at compile time.
- **Sequence counter.** A per-gateway atomic counter in eBPF needs a map; it is a one-slot array with `atomic_fetch_add`. During testing, LLVM's BPF backend lowered a Relaxed fetch-add to a plain `XADD` without `BPF_FETCH` (the returned value was garbage and every event got id 1); the probe uses SeqCst ordering, which emits a real `atomic_fetch_add`. Ids are taken after a successful reserve.
- **Epoch in the ordering key.** Kernel time restarts at reboot and the counter restarts when the probes reload, so the store orders by `(epoch, ktime_ns, seq_id)`.
- **CO-RE.** Field offsets inside `sk_buff` and `net_device` are resolved by the agent from BTF and passed through a map instead of compiler-generated CO-RE relocations.
- **Serialisation.** The WAL and the uplinks use an explicit little-endian codec rather than rkyv or FlatBuffers. Events are fixed-size plain data, so the format is just as zero-copy friendly, has no extra dependency, and is pinned down by tests.
- **MQTT-SN without a broker.** The store is its own MQTT-SN endpoint, so a PUBACK means "durably applied to the log", which is what the WAL needs before it may forget a batch. Going through a separate MQTT-SN gateway and MQTT broker would only tell the agent that the broker received it. The agent speaks standard MQTT-SN v1.2, so a broker can be put in between later if the store gains an MQTT subscriber.
- **Order across transports.** Each batch names the batch sent before it. That lets a UDP transport lose and reorder datagrams while the log stays in send order, and it still works when the WAL recycled unsent batches during a long outage (their ids are simply skipped).
- **Agent stats markers.** Load shedding intentionally creates sequence gaps. Markers let the twin distinguish them from loss; they also carry the gateway's architecture.
- **Rule-dependent state is separate.** Detector state lives in `Derived`, which counterfactual replay resets, so snapshots taken under production rules can seed a replay under different rules.

## Limitations and next steps

- Run on real CAN hardware (a CM4 with an MCP2518FD, an i.MX8M Plus with FlexCAN) and run `scripts/bench-cpu.sh` there; measure LTE latency with the MQTT-SN uplink.
- MQTT-SN traffic is signed but not encrypted (DTLS is not implemented). Use `wss://` where confidentiality matters.
- The read API and the UI have no authentication of their own.
- The store keeps one log file per gateway and holds the gateway's lock during a seek; very large fleets would want sharding and log segment rotation and compaction.
- The probe object is built per architecture because `pt_regs` layout and syscall numbers differ.

## Development

```sh
cargo test --workspace                     # 55 tests; one reads /sys/kernel/btf/vmlinux if present
cargo clippy --workspace --all-targets
scripts/build-probes.sh                    # needs nightly + rust-src + bpf-linker
cargo build --release && sudo scripts/kernel-test.sh   # loads the probes; needs vcan and can-utils
SKIP_CAN=1 sudo scripts/kernel-test.sh     # kernels without CONFIG_CAN
cargo run --release -p edge-twin --example seek_bench
cargo run --release -p edge-store --example seek_bench_file
```

Toolchains: stable Rust 1.98 or newer for the workspace (aya 0.16), nightly with `rust-src` for `probes/` (pinned by `probes/rust-toolchain.toml`). GitHub Actions (`.github/workflows/ci.yml`) runs clippy, the tests and the seek benchmark (`workspace`), builds the probe object (`probes`), loads the probes into the runner's kernel and checks CAN, drop and syscall capture end to end (`kernel`), and starts the Docker demo and checks that both gateways stream (`docker`).

## License

MIT for the workspace (see `LICENSE`). The eBPF programs in `probes/` are dual licensed MIT or GPL-2.0 and declare `Dual MIT/GPL` to the kernel, which is required for GPL-only BPF helpers such as `bpf_probe_read_kernel`.
