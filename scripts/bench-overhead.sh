#!/usr/bin/env bash
# Gateway CPU overhead at a fixed CAN frame rate on vcan0.
#
# Counts everything the monitoring costs the gateway: the agent's user and
# system CPU time (ring-buffer drain, shedding, batching, WAL, uplink) plus the
# run time of every attached BPF program (TC classifier, kfree_skb, sys_enter,
# which runs on every syscall of every process), from the kernel's own BPF
# statistics. The traffic generator and the event store are not counted: on a
# real gateway the bus produces the frames and the store runs elsewhere.
#
#   sudo scripts/bench-overhead.sh                     # 10,000 frames/s for 30 s, limit 3 %
#   RATE=5000 SECS=60 LIMIT=2 sudo scripts/bench-overhead.sh
#
# Exits non-zero when the overhead exceeds LIMIT percent of one core.
set -euo pipefail
cd "$(dirname "$0")/.."

RATE=${RATE:-10000}
SECS=${SECS:-30}
LIMIT=${LIMIT:-3.0}
BIN=${BIN:-target/release}
PROBES=${PROBES:-probes/target/bpfel-unknown-none/release/edge-probes}
PORT=${PORT:-7172}
SUDO=""
[ "$(id -u)" -eq 0 ] || SUDO=sudo
WORK=$(mktemp -d)
STORE_PID=""
AGENT_PID=""
cleanup() {
  [ -n "$AGENT_PID" ] && $SUDO kill "$AGENT_PID" 2>/dev/null || true
  [ -n "$STORE_PID" ] && kill "$STORE_PID" 2>/dev/null || true
  $SUDO ip link del vcan0 2>/dev/null || true
  $SUDO rm -rf "$WORK"
}
trap cleanup EXIT

$SUDO modprobe vcan
$SUDO ip link del vcan0 2>/dev/null || true
$SUDO ip link add dev vcan0 type vcan
$SUDO ip link set up vcan0
$SUDO sysctl -qw kernel.bpf_stats_enabled=1

cat > "$WORK/agent.toml" <<EOF
gateway_id = "00c0ffee0000be0c"
store_url = "ws://127.0.0.1:$PORT/ingest"

[probes]
path = "$PWD/$PROBES"
can_interfaces = ["vcan0"]
track_drops = true
audit_syscalls = true

[wal]
dir = "$WORK/wal"

# A realistic policy, so sys_enter's per-syscall fast path is part of the cost.
[[policies]]
comm = "can-bridge"
check_connect = true
syscalls = ["read", "write", "close"]
EOF

"$BIN/edge-store" --listen "127.0.0.1:$PORT" --data "$WORK/store" --no-fsync > "$WORK/store.log" 2>&1 &
STORE_PID=$!
$SUDO "$BIN/edge-agent" -c "$WORK/agent.toml" > "$WORK/agent.log" 2>&1 &
SUDO_PID=$!
for _ in $(seq 100); do
  grep -q "sys_enter auditor attached" "$WORK/agent.log" 2>/dev/null && break
  sleep 0.1
done
AGENT_PID=$(pgrep -f "edge-agent -c $WORK/agent.toml" | while read -r p; do [ "$p" != "$SUDO_PID" ] && echo "$p"; done | tail -1)
[ -n "$AGENT_PID" ] || { cat "$WORK/agent.log"; exit 1; }

# Snapshot of the agent's CPU time (ns) and the BPF programs' run time (ns).
sample() {
  $SUDO python3 - "$AGENT_PID" <<'EOF'
import os, sys
pid = sys.argv[1]
fields = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
tick = os.sysconf("SC_CLK_TCK")
cpu_ns = (int(fields[11]) + int(fields[12])) * 1_000_000_000 // tick
progs = {}
for fd in os.listdir(f"/proc/{pid}/fdinfo"):
    try:
        info = dict(l.split(":", 1) for l in open(f"/proc/{pid}/fdinfo/{fd}") if ":" in l)
    except OSError:
        continue
    if "prog_id" in info and "run_time_ns" in info:
        progs[info["prog_id"].strip()] = (int(info["run_time_ns"]), int(info["run_cnt"]))
print(cpu_ns, sum(t for t, _ in progs.values()), sum(c for _, c in progs.values()), len(progs))
EOF
}
events() { curl -sf "127.0.0.1:$PORT/api/gateways" | python3 -c 'import json,sys; print(sum(g["events"] for g in json.load(sys.stdin)))'; }

sleep 2
read -r CPU0 BPF0 CNT0 NPROG < <(sample)
EV0=$(events)
T0=$(date +%s%N)
python3 - "$RATE" "$SECS" <<'EOF'
import socket, struct, sys, time
rate, secs = int(sys.argv[1]), float(sys.argv[2])
s = socket.socket(socket.PF_CAN, socket.SOCK_RAW, socket.CAN_RAW)
s.bind(("vcan0",))
# Engine, wheel speeds, BMS (29-bit) and body ids at mixed rates, like a vehicle bus.
ids = [0x123] * 4 + [0x1A0] * 4 + [0x98FF00FE] * 2 + [0x600 + i for i in range(6)]
t0 = time.monotonic()
n = 0
while (now := time.monotonic() - t0) < secs:
    while n < int(now * rate):
        can_id = ids[n % len(ids)]
        data = struct.pack("<HHI", n & 0xFFFF, (n >> 4) & 0xFFFF, n)
        s.send(struct.pack("=IB3x8s", can_id, 8, data))
        n += 1
    time.sleep(0.0005)
print(f"sent {n} frames in {time.monotonic() - t0:.1f} s")
EOF
read -r CPU1 BPF1 CNT1 _ < <(sample)
T1=$(date +%s%N)
sleep 1
EV1=$(events)

python3 - <<EOF
wall = ($T1 - $T0) / 1e9
agent = ($CPU1 - $CPU0) / 1e9
bpf = ($BPF1 - $BPF0) / 1e9
runs = $CNT1 - $CNT0
total = (agent + bpf) / wall * 100
print(f"rate        {$RATE} frames/s for {wall:.1f} s, {$EV1 - $EV0} events stored")
print(f"agent CPU   {agent / wall * 100:6.2f} % of one core (user + system)")
print(f"BPF         {bpf / wall * 100:6.2f} % of one core ({$NPROG} programs, {runs} runs, {bpf * 1e9 / max(runs, 1):.0f} ns per run)")
print(f"total       {total:6.2f} % of one core (limit {$LIMIT} %)")
import sys
sys.exit(0 if total <= $LIMIT else 1)
EOF
