# Introduction

This is the documentation for an embedded Linux gateway that watches its own CAN bus, network stack and services with eBPF, and for the event-sourced digital twin that turns what the gateway saw into something an operator can scrub through like a video.

The gateway captures SocketCAN traffic, silent kernel packet drops and out-of-policy syscalls with eBPF, survives uplink outages with a flash-safe write-ahead log, and streams everything over WebSocket or MQTT-SN to an event store. The store keeps one append-only, strictly ordered log per gateway and a digital twin next to it. The twin rebuilds the gateway's state at any past instant in a few milliseconds, learns what normal traffic looks like on each gateway and flags departures from it, points at where an incident began, and replays recorded incidents against modified detection rules side by side with production.

![The UI: fleet view, one gateway's twin, scrubbing back to an incident, an alert marker, side-by-side counterfactual replay](screenshots/twin-demo.gif)

## What is in the box

| Component | Crate or path | What it does |
|---|---|---|
| Kernel probes | `probes/` (`edge-probes`, `no_std`, BPF target) | TC classifier on `can0`/`vcan0` for CAN and CAN FD frames, `tp_btf/kfree_skb` for drops with the exact `enum skb_drop_reason`, `raw_tp/sys_enter` for per-service syscall allowlists and IPv4/IPv6 `connect()` checks. One shared `BPF_MAP_TYPE_RINGBUF`. |
| Shared types | `crates/edge-common` | The 96-byte `TelemetryEvent`, map value types, the little-endian wire codec with HMAC signatures, the MQTT-SN codec, the signed over-the-air manifest format, and a deterministic traffic generator. |
| Edge agent | `crates/edge-agent` | Loads the probes, resolves kernel struct offsets from BTF, drains the ring buffer through Tokio `AsyncFd`, sheds load, writes a bounded WAL of 64 KiB segments, streams signed batches over WebSocket or MQTT-SN, and applies signed rule and probe updates over the air. Also has a `--simulate` mode. |
| Event store | `crates/edge-store` | Per-gateway segmented append-only log in strict `(epoch, ktime_ns, seq_id)` order, exactly-once ingest on any transport, twin snapshots, LZ4 packing and a per-gateway disk budget, alert notifications to Slack, webhooks and email, the over-the-air bundle server, Prometheus metrics, the HTTP API and the web UI. Also ships `edge-ota`, the bundle signing tool. |
| Digital twin | `crates/edge-twin` | Pure state machine `S_t = f(S_{t-1}, E_t)`: DBC decoding, drop counters, process and connection tracking, fixed rules and learned baselines, root-cause hints, snapshot plus delta seeking and counterfactual replay. No clocks, no I/O. |
| Packaging | `scripts/build-release.sh`, `deploy/` | Release tarballs for x86_64 and aarch64, a Yocto layer, a Buildroot external tree, systemd units and sample configuration. |

## Headline numbers

| Target | Measured |
|---|---|
| Gateway CPU below 3% of one core at 10,000 CAN frames/s | 1.3% to 2.4% on GitHub runners, measured in CI on every push |
| 0% ring-buffer drops | 0 reserve failures and contiguous sequence ids in the kernel CI test |
| Exactly-once, in-order delivery | Verified over WebSocket with a link cut mid-stream and over MQTT-SN with 5% loss each way plus reordering |
| Seek to any instant of a 1M-event trace in under 150 ms | p99 5.9 ms from disk, 9.1 ms from LZ4-packed segments |
| Storage | 104 bytes per event for the live segment, about 9 bytes per event once a segment is packed |

The full list, with how each number was measured, is in [Validation and benchmarks](benchmarks.md).

## Where to start

- To see it running in two minutes, follow the [Quick start](quickstart.md) and then the [tour of the UI](tour.md).
- To understand how the pieces fit, read the [architecture overview](architecture.md).
- To put an agent on a board, read [Running on a real gateway](gateway.md) and [Configuration](configuration.md).
- To integrate with the store, see the [HTTP API](api.md) and the [Rust API documentation](rustdoc.md).

The source is at [github.com/Y2marcos/ebpf-edge-twin](https://github.com/Y2marcos/ebpf-edge-twin). Everything is Rust: the kernel probes are written with [aya](https://aya-rs.dev) and compiled to BPF bytecode on the build host, so the gateway needs no LLVM, clang, libbpf or kernel headers, only one agent binary, one BPF object and a kernel built with BTF.
