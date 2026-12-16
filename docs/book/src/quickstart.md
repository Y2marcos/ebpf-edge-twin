# Quick start

There are two ways to see the system running without a gateway board: the Docker Compose demo, which starts everything with one command, and running the binaries directly. Neither needs root or CAN hardware: the agent's simulator generates CAN frames, kernel drops and syscall alerts, paced against the real monotonic clock, and runs a scripted incident.

## With Docker

```sh
git clone https://github.com/Y2marcos/ebpf-edge-twin
cd ebpf-edge-twin
docker compose up --build
```

Then open <http://localhost:7070>. The demo starts:

| Service | What it is |
|---|---|
| `store` | The event store with the twin UI on port 7070, MQTT-SN on UDP 1884 (plain) and 1885 (DTLS), a 1 GB disk budget per gateway, alert notifications and an over-the-air bundle directory |
| `gateway-websocket` | Simulated gateway `00c0ffee00000002`, 3,000 CAN frames/s over WebSocket |
| `gateway-mqttsn` | Simulated gateway `00c0ffee00000003`, 1,000 CAN frames/s over MQTT-SN inside DTLS (encrypted UDP) |
| `gateway-loaded` | Simulated gateway `00c0ffee00000004`, whose ring buffer runs 97% full, so it sheds load and loses events in the kernel |
| `alert-sink` | A small webhook receiver on port 8080 that checks each notification's signature and prints it |

Each gateway signs its batches with its own token from `deploy/demo/tokens`, and the store refuses anything else. On the first two, a scripted incident unfolds over the first 90 to 120 seconds: a wheel-speed id goes silent, the coolant temperature climbs, a burst of packet drops, a compromised service runs `execve` and connects to an unknown host, and someone injects spoofed engine frames.

Things to try once it is running:

```sh
# Live alerts, each with its root-cause hint and a link into the twin
docker compose logs -f alert-sink

# Send a test notification to every configured sink
curl -X POST http://localhost:7070/api/notify/test

# Push a signed rules update to every gateway over the air
docker compose exec store edge-ota publish --key /etc/edge-demo/ota-demo.key \
    --dir /data/ota --rules /etc/edge-demo/ota-rules.toml --notes "demo rules"
curl -s http://localhost:7070/api/ota        # which gateway runs which bundle

# Prometheus metrics, disk usage and retention per gateway
curl -s http://localhost:7070/metrics | grep edge_gateway_disk
```

The key in `deploy/demo/ota-demo.key` and the tokens in `deploy/demo/tokens` are for this demo only; see [Over-the-air updates](ota.md) for how to make real ones.

## Without Docker

Needs Rust 1.98 or newer on Linux or macOS.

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

Useful variations:

- `--sim-ring-fill 97` on an agent shows a degraded gateway in the fleet view; `--sim-seed N` gives each simulated gateway different values.
- `edge-store --retain-bytes 200M` turns on the per-gateway disk budget; watch the fleet card's disk line and `first_index` in `/api/gateways` move once the budget is reached. See [Retention and compaction](retention.md).
- `edge-store --alerts deploy/demo/alerts.toml` together with `python3 deploy/demo/alert_sink.py` sends every live alert to a local webhook receiver. See [Alert notifications](alerting.md).
- Without `--tokens` the store accepts unsigned batches from anyone and says so in its log; that is fine on a laptop.
- To see partition tolerance, stop the store for a while and start it again: the agents keep writing to their WALs and drain them in order once the store is back.

## On a real kernel

To load the actual eBPF probes on your machine (Linux 5.17 or newer with BTF), build them and run the kernel test, which is what CI does on every push:

```sh
rustup toolchain install nightly --component rust-src
cargo install bpf-linker
scripts/build-probes.sh
cargo build --release
sudo scripts/kernel-test.sh          # needs vcan and can-utils; SKIP_CAN=1 without CONFIG_CAN
```

[Running on a real gateway](gateway.md) covers the rest: kernel configuration, cross-compiling for arm64 and installing the agent as a service.
