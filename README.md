# eBPF Edge Gateway with a Time-Travel Digital Twin

An embedded Linux gateway that captures SocketCAN traffic, silent kernel packet drops and out-of-policy syscalls with eBPF, survives uplink outages with a flash-safe write-ahead log, and streams everything to an event-sourced digital twin that can rebuild the gateway's state at any past instant in a few milliseconds and replay recorded incidents against modified detection rules.

Everything is Rust. The kernel probes are written with [aya](https://aya-rs.dev) (`aya-ebpf`, `no_std`) and compiled to BPF bytecode on the build host, so the gateway's root filesystem needs no LLVM, clang, libbpf or kernel headers: just one agent binary, one BPF object and a kernel built with BTF.

![Twin web UI at the live head of a gateway stream](docs/screenshots/01-twin-live-head.png)

## Contents

- [What is in the box](#what-is-in-the-box)
- [Status: what has been verified, and where](#status-what-has-been-verified-and-where)
- [Architecture](#architecture)
- [Repository layout](#repository-layout)
- [Quick start without a kernel](#quick-start-without-a-kernel)
- [Running on a real gateway](#running-on-a-real-gateway)
- [The event record](#the-event-record)
- [Layer 1: kernel probes](#layer-1-kernel-probes)
- [Layer 2: edge agent](#layer-2-edge-agent)
- [Layer 3: event store](#layer-3-event-store)
- [Layer 4: digital twin](#layer-4-digital-twin)
- [Screenshots](#screenshots)
- [Validation and benchmarks](#validation-and-benchmarks)
- [Design decisions and deviations from the original design](#design-decisions-and-deviations-from-the-original-design)
- [Limitations and next steps](#limitations-and-next-steps)
- [Development](#development)
- [License](#license)

## What is in the box

| Component | Crate / path | What it does |
|---|---|---|
| Kernel probes | `probes/` (`edge-probes`, `no_std`, BPF target) | TC classifier on `can0`/`vcan0` for CAN and CAN-FD frames, `tp_btf/kfree_skb` for drops with the exact `enum skb_drop_reason`, `raw_tp/sys_enter` for per-service syscall allowlists and `connect()` destination checks. One shared `BPF_MAP_TYPE_RINGBUF`. |
| Shared types | `crates/edge-common` | `TelemetryEvent` (96 bytes, `#[repr(C)]`, no padding) and map value types used by both kernel and user space; portable little-endian wire codec; deterministic synthetic traffic generator. |
| Edge agent | `crates/edge-agent` | Loads and attaches the probes, resolves kernel struct offsets from BTF, drains the ring buffer through Tokio `AsyncFd`, sheds load by CAN delta compression, writes batches to a bounded ring of preallocated 64 KiB WAL segments, and streams them over WebSocket with at-least-once delivery. Also has a `--simulate` mode. |
| Event store | `crates/edge-store` | Per-gateway append-only log with strict `(epoch, ktime_ns, seq_id)` ordering, a reorder window backed by a crash journal, exactly-once batch application, periodic twin snapshots, and the HTTP/WebSocket API plus the web UI. |
| Digital twin | `crates/edge-twin` | Pure state machine `S_t = f(S_{t-1}, E_t)`: DBC signal decoding, interface drop counters, process and connection tracking, rule-based alerts. Snapshot + delta seeking, scrubbing, and counterfactual replay. No clocks, no I/O. |

## Status: what has been verified, and where

All of the following was run on a Linux 6.18 x86_64 VM (Firecracker) while building this repository.

| Item | Result |
|---|---|
| Workspace tests | 46 tests, all passing (`cargo test --workspace`) |
| Probes compile to BPF | Yes: nightly Rust + bpf-linker 0.13, BPF CPU v3. Stack: classifier 152 B, kfree_skb 32 B, sys_enter 328 B (limit 512 B) |
| Probes pass the kernel verifier and attach | Yes, all four programs (`can_ingress`, `can_egress`, `kfree_skb`, `sys_enter`) on kernel 6.18 |
| `kfree_skb` capture from the real kernel | Yes: UDP to a closed port produced `NO_SOCKET` (3) drops with interface, reason and IPv4 header; the twin raised a drop-burst alert |
| `sys_enter` auditing from the real kernel | Yes: an allowlisted `python3` produced alerts for unlisted syscalls, a high-priority `execve` alert, and a denied `connect()` to 203.0.113.7:4444 |
| Kernel sequence ids | Contiguous: 2,005 events, ids 0..2004, no gaps |
| SocketCAN capture with real frames | Not yet: that VM's kernel has no `CONFIG_CAN`. The classifier passed the verifier and attached (on `lo`), but frame decoding has only been exercised through the simulator. Run it against `vcan0` with `scripts/vcan-setup.sh` and `scripts/can-traffic.sh`. |
| End-to-end partition test | Yes: 30,000 events written to the WAL with the store down, store started, uplink cut mid-stream and resumed; every event arrived exactly once, strictly ordered, with no unexplained sequence gaps |
| Seek speed, 1M events | p99 3.3 ms in memory, p99 3.5 ms from the on-disk store (target 150 ms) |
| CPU overhead at 10k frames/s, LTE latency | Not measured yet: needs the target board and a CAN bus. `scripts/bench-cpu.sh` does the measurement. |

## Architecture

```
 Gateway (Raspberry Pi CM4 / i.MX8M Plus / QEMU aarch64)                     Host or cloud
 ┌────────────────────────────────────────────────────────────┐            ┌────────────────────────────────────┐
 │ kernel                                                     │            │ edge-store                         │
 │  can0 ──TC ingress/egress──► can_ingress / can_egress ─┐   │            │                                    │
 │  any skb ──tp_btf/kfree_skb──► kfree_skb ──────────────┼─► │            │  /ingest (WebSocket)               │
 │  syscalls ──raw_tp/sys_enter──► sys_enter ─────────────┘   │            │     │ exactly-once by batch_id     │
 │        maps: EVENTS (ringbuf), SEQ, STATS, SKB_LAYOUT,     │            │     ▼                              │
 │              POLICY, CONNECT_ALLOW, ALERT_SEEN             │            │  reorder window (+ journal)        │
 ├─────────────────────────── EVENTS ringbuf ─────────────────┤            │     │ strict (epoch, ktime, seq)   │
 │ edge-agent (Tokio)                                         │            │     ▼                              │
 │  AsyncFd drain ─► load shedder ─► batcher ─► WAL ring ─────┼─WebSocket─►│  append-only log ─► snapshotter    │
 │  (epoll wakeup)   (delta compress  (+ agent   (64 KiB       │  binary    │     │                  │           │
 │                    above 75% fill)  stats)     segments)    │  batches  │     ▼                  ▼           │
 │  BTF offset resolver, clock offset, uplink with backoff    │ ◄── acks ──│  digital twin: seek, scrub,        │
 └────────────────────────────────────────────────────────────┘            │  counterfactual replay, web UI     │
                                                                           └────────────────────────────────────┘
```

| Layer | Runtime | Responsibility | Constraint honoured |
|---|---|---|---|
| 1. Kernel probes | `aya-ebpf`, `no_std` | Emit fixed-size events for CAN frames, drops and policy violations into one ring buffer | 512-byte stack (max 328 used), no heap, bounded loops only, events built in place inside the reserved ring-buffer slot |
| 2. Edge agent | Rust, aya, Tokio | Drain, stamp clock offsets, shed load, batch, persist, stream | Keeps recording through network partitions; WAL is bounded and flash-friendly |
| 3. Event store | Rust, axum | Immutable per-gateway streams, snapshots | Strict monotonic order by kernel time and sequence id, exactly-once ingest |
| 4. Digital twin | Rust (pure) + web UI | Rebuild state at any instant, replay incidents against new rules | Transition function reads nothing but its inputs |

## Repository layout

```
.
├── Cargo.toml                  workspace (common, twin, store, agent)
├── probes/                     eBPF programs (separate crate: nightly + bpfel-unknown-none)
│   ├── src/main.rs
│   ├── build.rs                selects pt_regs layout / syscall numbers per target arch
│   └── .cargo/config.toml      target, build-std, bpf-linker, BPF CPU v3
├── crates/
│   ├── edge-common/            TelemetryEvent, map types, wire codec, synthetic traffic
│   ├── edge-agent/             agent binary: probes, BTF, shedder, WAL, uplink, simulator
│   ├── edge-store/             store binary: log, partitions, snapshots, API, ui.html
│   └── edge-twin/              pure twin: DBC decoder, state, rules, replay
├── deploy/
│   ├── agent.toml              commented agent configuration
│   ├── twin/gateway.dbc        sample DBC (matches the simulator)
│   ├── twin/rules.json         sample production rules
│   ├── kernel/bpf.config       Kconfig fragment for Yocto / Buildroot
│   └── systemd/                unit files for agent and store
├── scripts/                    build-probes, vcan setup, CAN traffic, netem, CPU benchmark
└── docs/screenshots/
```

## Quick start without a kernel

This runs the whole pipeline (agent, WAL, uplink, store, twin, UI) on any Linux or macOS machine with Rust 1.98 or newer. No root, no CAN hardware: the agent's simulator generates CAN, drop and syscall-alert events paced against the real monotonic clock, including a scripted incident.

```sh
cargo build --release

# Terminal 1: event store + twin UI on http://127.0.0.1:7070
./target/release/edge-store --data ./data

# Terminal 2: simulated gateway, 3,000 frames/s, incident unfolding over 60 s
./target/release/edge-agent --simulate --sim-rate 3000 --sim-incident-secs 60 \
    --gateway-id 00c0ffee00000002 --wal-dir ./data/wal \
    --store-url ws://127.0.0.1:7070/ingest
```

Open http://127.0.0.1:7070. The page follows the live head. Drag on the timeline, use the slider or the arrow keys (Shift for 1,000 events) to scrub; click any alert to jump to the event that raised it.

To see partition tolerance, stop the store for a while and start it again: the agent keeps writing to its WAL and drains it in order once the store is back.

## Running on a real gateway

**1. Kernel.** Merge `deploy/kernel/bpf.config` into the board's kernel configuration. The important options are `CONFIG_BPF_SYSCALL`, `CONFIG_BPF_JIT` (needed on ARM64 for near-native probe speed), `CONFIG_DEBUG_INFO_BTF` (provides `/sys/kernel/btf/vmlinux`), `CONFIG_NET_CLS_BPF` and `CONFIG_CAN_VCAN`. Minimum kernel version is 5.17.

**2. Build the probes** (on the build host, not the gateway):

```sh
rustup toolchain install nightly --component rust-src
cargo install bpf-linker            # or unpack a release tarball from github.com/aya-rs/bpf-linker
scripts/build-probes.sh             # -> probes/target/bpfel-unknown-none/release/edge-probes
EDGE_BPF_TARGET_ARCH=aarch64 scripts/build-probes.sh   # for an arm64 gateway
```

**3. Build the agent** for the gateway, for example `cargo build --release --target aarch64-unknown-linux-gnu -p edge-agent` with a cross linker, or natively on the board.

**4. Install** `edge-agent` to `/usr/bin`, the probe object to `/usr/lib/edge-agent/edge-probes`, `deploy/agent.toml` to `/etc/edge-agent/agent.toml` (set `gateway_id`, `store_url`, interfaces and policies), and `deploy/systemd/edge-agent.service`.

**5. Try it on `vcan0` first:**

```sh
sudo scripts/vcan-setup.sh vcan0
sudo ./target/release/edge-agent -c deploy/agent.toml --can vcan0 --store-url ws://<store>:7070/ingest
scripts/can-traffic.sh vcan0 10000      # about 10,000 frames/s with can-utils
```

**6. Impair the network** to test partition tolerance: `sudo scripts/netem.sh eth0 partition`, then `sudo scripts/netem.sh eth0 clear`.

`edge-agent --list-drop-reasons` prints the running kernel's `enum skb_drop_reason`, which is how to read the numeric reasons in the UI (the numbering differs between kernel versions).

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
    pub payload: [u8; 64],      // CAN-FD data, L3 header, or comm/uid/sockaddr
}                               // 96 bytes, 8-byte aligned, no padding
```

| `kind` | `code` | `flags` | `payload` |
|---|---|---|---|
| 1 CAN frame | 11-bit or 29-bit id (masked) | `EFF`, `RTR`, `ERR`, `FD`, `EGRESS` | up to 8 (CAN) or 64 (CAN-FD) data bytes |
| 2 skb drop | `enum skb_drop_reason` | `L3_PAYLOAD`, `IIF_FALLBACK` | first 64 bytes from the network header |
| 3 syscall alert | syscall number | `SYSCALL_NOT_ALLOWED`, `UID_MISMATCH`, `CONNECT_DENIED`, `HIGH_PRIORITY` | comm (16), uid (4), sockaddr (16) |
| 4 agent stats | 0 | 0 | cumulative kernel losses, shed frames, WAL drops (3 x u64) |

Everything that leaves the gateway is re-encoded field by field in little-endian (`crates/edge-common/src/wire.rs`), so an aarch64 gateway and an x86_64 store always agree on the bytes.

## Layer 1: kernel probes

Source: `probes/src/main.rs`.

**SocketCAN capture (`classifier`, TC ingress and egress).** Attached to each configured CAN interface. It checks `skb->protocol` for `ETH_P_CAN` (0x000C) or `ETH_P_CANFD` (0x000D), reads `can_id` and length from the frame header, masks the 11-bit or 29-bit identifier, records the EFF/RTR/ERR bits, and copies 8 or 64 data bytes with constant-size loads straight into the reserved ring-buffer slot. It returns `TC_ACT_UNSPEC`, so it only observes and never changes forwarding. No socket is opened, so the kernel never clones the `sk_buff` for it. On kernels 6.6 and newer aya attaches through TCX links; older kernels use the netlink `clsact` path.

**Silent drop tracking (`tp_btf/kfree_skb`).** The BTF tracepoint receives `(skb, location, reason[, rx_sk])`; `reason` is the third argument on every kernel since 5.17. Normal consumption (`SKB_CONSUMED`) is skipped. For real drops the probe records the reason, `skb->dev->ifindex` (falling back to `skb->skb_iif`), and 64 bytes from `skb->head + skb->network_header`.

Rust eBPF does not yet emit CO-RE field relocations for hand-written kernel structs, so the agent performs that relocation itself: it parses `/sys/kernel/btf/vmlinux` at start-up (`crates/edge-agent/src/btf.rs`, including members nested in anonymous unions such as `struct_group()` in `sk_buff`) and writes the offsets into the `SKB_LAYOUT` map. The same probe object therefore runs on any BTF-enabled kernel. On the test kernel the resolved layout was `dev` 16, `skb_iif` 144, `head` 192, `network_header` 180, `net_device.ifindex` 224.

**Behavioural syscall auditing (`raw_tp/sys_enter`).** The `POLICY` hash map maps a service's `comm` to an expected UID and a 512-bit syscall bitmask. Processes that are not listed cost one helper call and one hash lookup and are otherwise ignored, so steady-state I/O of the rest of the system adds nothing. For listed services the probe raises an alert when the syscall is not in the mask, when the UID differs, or when `connect()` targets an IPv4 address that is not in `CONNECT_ALLOW` (the `sockaddr` is read from user memory through the architecture's `pt_regs`). `execve`, `execveat`, `ptrace`, `init_module`, `finit_module`, `bpf` and `unshare` are flagged high priority. Identical alerts (same pid, syscall and destination) are rate-limited to one per second through an LRU map, so a misbehaving service cannot flood the ring.

**One shared ring buffer.** `BPF_MAP_TYPE_RINGBUF` (1 MiB by default) keeps a single ordered stream across CPUs and costs far less memory than per-CPU perf buffers on a 256 MB board. Each event is built in place inside `bpf_ringbuf_reserve()` memory. When reserve fails the probe increments `STATS[RINGBUF_RESERVE_FAILED]`, which the agent reports and the twin turns into a `KernelLoss` alert. Every 64th event the probe samples `BPF_RB_AVAIL_DATA` and `BPF_RB_RING_SIZE` so the agent knows the fill level.

**Sequence ids.** `SEQ` is a one-slot array; the probe takes `atomic_fetch_add` only after a successful reserve, so events lost in the kernel do not consume ids and any later gap means loss after the kernel. This needs BPF CPU v3 (kernel 5.12 or newer).

## Layer 2: edge agent

Source: `crates/edge-agent/src/`.

- **Ring-buffer drain (`probes.rs`).** The ring buffer's fd is registered with Tokio's `AsyncFd`; the task sleeps in epoll until the kernel signals data, then drains every available record. An idle bus costs no CPU.
- **Clock (`clock.rs`).** `bpf_ktime_get_ns()` is `CLOCK_MONOTONIC`. Each batch carries `CLOCK_REALTIME - CLOCK_MONOTONIC`, measured between two monotonic reads (tightest of five tries), so the store can convert kernel time to NTP-synced wall time while NTP slews.
- **Adaptive load shedding (`shed.rs`).** Below 75% ring fill every frame is forwarded. Above it, non-critical CAN ids switch to delta compression: a frame goes out only if its payload changed or 100 ms passed since the last forwarded copy (the keepalive keeps the twin's CAN timeout rules from firing falsely). Drops, security alerts, RTR/error frames and configured critical ids are never shed. Normal mode returns below 50% (hysteresis). A rate trigger (`shed_above_rate_hz`, for example 5,000) is available as an option.
- **Batches and agent stats markers (`pipeline.rs`).** Batches close at 512 events or 20 ms. Each one ends with a synthetic `kind = 4` event carrying cumulative kernel losses, shed frames and WAL drops, so the twin can tell an explained sequence gap (shedding) from real loss.
- **Flash-safe WAL (`wal.rs`).** A bounded ring (default 256 x 64 KiB = 16 MiB) of segments that are preallocated when created and written with large positional writes, so steady-state writes never change file sizes. Writes are flushed at 32 KiB or after 1 s (configurable, or point the directory at tmpfs). Each record has a CRC; a torn tail after power loss is ignored on restart. When the ring is full the oldest unsent segment is recycled and its events are counted and reported. Batch ids stay strictly increasing across restarts, and the acknowledged position is persisted before acknowledged segments are deleted.
- **Uplink (`uplink.rs`).** WebSocket with binary batch frames and a window of 16 batches in flight. The store acknowledges every batch; unacknowledged batches are resent after a reconnect (exponential backoff from 250 ms to 30 s). The send timestamp is stamped into the batch at send time, not at WAL time, so latency is measured correctly after an outage.
- **Epochs.** Every probe load increments a persisted epoch, because reloading the probes restarts the sequence counter and a reboot restarts kernel time.

Configuration is a TOML file; see the commented `deploy/agent.toml`. Syscalls in policies can be given by name (resolved for the gateway's own architecture) or by number.

## Layer 3: event store

Source: `crates/edge-store/src/`.

- **Log (`log.rs`).** One append-only file per gateway of fixed 104-byte records (epoch + event + CRC32). Record `i` lives at byte `i * 104`, so random access and binary search by key need no separate index. A torn or corrupt tail is truncated on open.
- **Ordering (`partition.rs`).** The total order is `(epoch, timestamp_ns, seq_id)`. Ring-buffer output is only roughly ordered by time across CPUs, so events wait in a reorder window (50 ms of kernel time by default) before they are committed. Events that arrive after their slot has been committed are kept in `late.log` and counted, never silently dropped.
- **Exactly once.** A batch whose id is at or below the last applied id is acknowledged and ignored. Accepted events are written to a journal before the acknowledgement, so a crash while events are still inside the reorder window loses nothing.
- **Snapshots (`snapshots.rs`).** A snapshot builder follows the log head and writes the full twin state every 10,000 events or 30 s of kernel time, whichever comes first (written atomically, checksummed). Because the policy uses event time, snapshot positions are themselves deterministic.

### HTTP and WebSocket API

| Method and path | Purpose |
|---|---|
| `GET /ingest` (WebSocket) | Agent ingest: binary batch frames in, `{"ack": <batch_id>, "duplicate": bool}` text frames out |
| `POST /api/ingest` | Same as above, one batch per request |
| `GET /api/gateways` | Gateways with event counts, pending reorder events, losses, last batch |
| `GET /api/gateways/{gw}/state?index=N` or `?epoch=E&t=NS` | Twin state at a log index or kernel timestamp, with seek statistics |
| `GET /api/gateways/{gw}/timeline` | Cumulative counters per snapshot and the latest alerts (drives the timeline) |
| `GET /api/gateways/{gw}/events?from=N&limit=M` | Raw decoded events |
| `POST /api/gateways/{gw}/counterfactual` | `{from, to, warmup, rules}`: replay a range under candidate rules and diff the alerts |
| `GET /api/rules`, `GET /api/metrics` | Production rules; twin sync latency (p50, p99, max) |
| `GET /` | Web UI |

## Layer 4: digital twin

Source: `crates/edge-twin/src/`.

The twin is the transition function `S_t = f(S_{t-1}, E_t)` in `engine.rs`. `Twin::apply` reads only the state, the event, the DBC and the rules: no clock, no I/O, no randomness, and only ordered containers, so two replays of the same log produce byte-identical states on any machine (checked by a 64-bit digest in the tests and the benchmark).

**State (`state.rs`).** Last frame, count and inter-arrival period per interface and CAN id; decoded signal values (`Message.Signal`) through the DBC; per-interface drop counters by reason and protocol; processes and outbound connections seen in security events; sequence tracking; agent loss counters; and the rule-dependent part (alert history and detector windows) kept separately in `Derived`.

**DBC decoding (`dbc.rs`).** `BO_`/`SG_` with Intel and Motorola byte order, signed values, factor and offset, ranges, units and multiplexed signals (`M`/`mN`). Extended ids use the DBC convention of bit 31 set.

**Rules (`Rules`, loaded from JSON).** Drop bursts per interface (N drops in a sliding window), signal ranges (explicit limits or DBC ranges, with hysteresis so a value hovering at the limit does not flap), CAN id timeouts, syscall alerts with an accept list, unexplained sequence gaps, and ring-buffer losses.

**Seeking (`replay.rs`).** A snapshot at index `n` is the state after events `[0, n)`. To show time `T`, the replayer finds `n` = number of events with key `<= T` (binary search), loads the nearest snapshot at or before `n`, and applies the remaining events. A scrubbing cursor continues forward from its current position when that is closer than reloading. Worst case is one snapshot decode plus fewer than 10,000 events.

**Counterfactual replay.** `counterfactual()` replays a log range under the production rules and under candidate rules side by side and reports alerts raised only by one of them. Snapshots contain production detector state, so both runs start from the snapshot's rule-independent state with cold detectors; a warm-up range lets windowed detectors fill before the compared range begins.

## Screenshots

All screenshots were taken from this code running in the build VM: the simulated gateway `00c0ffee00000002` and gateway `00c0ffee000000aa`, whose events came from the real kernel probes.

**Live head.** Signals decoded through the DBC, CAN ids with periods, drops by reason, processes and denied connections, and the events just before the cursor. The header shows the twin sync latency.

![Live head](docs/screenshots/01-twin-live-head.png)

**Scrubbed back to the moment wheel-speed id 0x1A0 went silent.** The state is rebuilt from the nearest snapshot plus deltas; the readout shows how.

![Scrubbed to the CAN timeout](docs/screenshots/02-scrubbed-to-can-timeout.png)

**Scrubbed to the intrusion.** `can-bridge` calls `execve` and connects to 203.0.113.7:4444 while the coolant temperature is climbing.

![Scrubbed to the intrusion](docs/screenshots/03-scrubbed-to-intrusion.png)

**Counterfactual replay.** The recorded incident replayed with edited rules: `execve` accepted, drop-burst threshold raised to 1,000, coolant limit lowered to 95 degC. The left column shows what production flagged that the edit would miss; the right shows what the edit would flag instead, and how much earlier.

![Counterfactual replay](docs/screenshots/04-counterfactual-replay.png)

**Events from the real kernel.** Drops captured by `kfree_skb` (reason 3, `NO_SOCKET`) and syscall alerts from `sys_enter` on Linux 6.18.

![Real kernel capture](docs/screenshots/05-real-kernel-capture.png)

**The agent loading the probes on Linux 6.18**, with the sk_buff layout it resolved from BTF.

![Agent loading probes](docs/screenshots/06-agent-loading-probes-kernel-6.18.png)

**Tests and benchmarks.**

![Tests and benchmarks](docs/screenshots/07-tests-and-benchmarks.png)

## Validation and benchmarks

| Metric | Target | Measured here | How |
|---|---|---|---|
| Time-travel seek speed | < 150 ms to any timestamp in a 1M-event trace | In memory: p50 1.6 ms, p99 3.3 ms, max 3.9 ms. On-disk store: p50 1.7 ms, p99 3.5 ms, max 4.0 ms | `cargo run --release -p edge-twin --example seek_bench`; `cargo run --release -p edge-store --example seek_bench_file` (500 random timestamps, cold cursor each time, snapshot every 10,000 events) |
| Determinism | Snapshot path equals full replay | Equal digests at 40 random points and at the end of a 1M-event trace | `tests/replay.rs`, `seek_bench` |
| Replay throughput | n/a | 3.4 M events/s from genesis | `seek_bench` |
| Twin sync latency | < 50 ms p99 LAN, < 250 ms LTE | 0.6 ms p99 on loopback (agent and store on one host) | `GET /api/metrics`; LAN and LTE need the real network |
| Event drop rate | 0% ring-buffer drops under burst | 0 reserve failures and contiguous sequence ids during a 2,000-packet drop burst | `STATS` map, twin `KernelLoss` and `SequenceGap` alerts |
| Gateway CPU overhead | < 3% of one core at 10,000 frames/s | Not measured yet (needs the board) | `scripts/bench-cpu.sh`: `pidstat` for the agent plus `bpftool` run-time per program with `kernel.bpf_stats_enabled=1` |

## Design decisions and deviations from the original design

- **Field order of `TelemetryEvent`.** The original sketch placed `kind: u8` before `ifindex: u32`, which leaves 3 bytes of implicit padding (and 6 more at the end). Uninitialised padding leaks stale bytes and makes byte-level hashing non-deterministic, so `flags` and `payload_len` now sit next to `kind`. The struct is 96 bytes with no padding, checked at compile time.
- **Sequence counter.** A per-gateway atomic counter in eBPF needs a map; it is a one-slot array with `atomic_fetch_add`. During testing, LLVM's BPF backend lowered a Relaxed fetch-add to a plain `XADD` without `BPF_FETCH` (the returned value was garbage and every event got id 1); the probe uses SeqCst ordering, which emits a real `atomic_fetch_add`. Ids are taken after a successful reserve.
- **Epoch in the ordering key.** Kernel time restarts at reboot and the counter restarts when the probes reload, so the store orders by `(epoch, ktime_ns, seq_id)`.
- **CO-RE.** Field offsets inside `sk_buff` and `net_device` are resolved by the agent from BTF and passed through a map instead of compiler-generated CO-RE relocations.
- **Serialisation.** The WAL and the uplink use an explicit little-endian codec rather than rkyv or FlatBuffers. Events are fixed-size plain data, so the format is just as zero-copy friendly, has no extra dependency, and is pinned down by tests.
- **Transport.** WebSocket is implemented. MQTT-SN is not; the uplink is a small module behind the WAL, so another transport only needs send and acknowledge.
- **Agent stats markers.** Load shedding intentionally creates sequence gaps. Markers at the end of every batch let the twin distinguish them from loss.
- **Rule-dependent state is separate.** Detector state lives in `Derived`, which counterfactual replay resets, so snapshots taken under production rules can seed a replay under different rules.

## Limitations and next steps

- Validate CAN and CAN-FD capture on `vcan0` and on a real bus, and run `scripts/bench-cpu.sh` on the CM4 and the i.MX8M Plus.
- `connect()` checks cover IPv4 only; IPv6 destinations are recorded but not checked against an allowlist.
- Syscall names in the UI are numbers (the store does not know the gateway's architecture); the agent could send a name table.
- The store keeps one log file per gateway and holds the gateway's lock during a seek; very large fleets would want sharding and log segment rotation and compaction.
- MQTT-SN uplink, TLS and authentication for the ingest endpoint, and DBC `VAL_` value tables are not implemented.
- The probe object is built per architecture because `pt_regs` layout and syscall numbers differ.

## Development

```sh
cargo test --workspace                     # 46 tests; one reads /sys/kernel/btf/vmlinux if present
cargo clippy --workspace --all-targets
scripts/build-probes.sh                    # needs nightly + rust-src + bpf-linker
cargo run --release -p edge-twin --example seek_bench
cargo run --release -p edge-store --example seek_bench_file
```

Toolchains: stable Rust 1.98 or newer for the workspace (aya 0.16), nightly with `rust-src` for `probes/` (pinned by `probes/rust-toolchain.toml`). GitHub Actions (`.github/workflows/ci.yml`) runs clippy, the tests, the seek benchmark, and builds the probe object.

## License

MIT for the workspace (see `LICENSE`). The eBPF programs in `probes/` are dual licensed MIT or GPL-2.0 and declare `Dual MIT/GPL` to the kernel, which is required for GPL-only BPF helpers such as `bpf_probe_read_kernel`.
