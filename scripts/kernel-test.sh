#!/usr/bin/env bash
# Kernel integration test. Loads the real probes into the running kernel,
# drives a virtual CAN bus, a closed UDP port and an audited process, then
# checks through the store's API that the twin received exactly what was sent.
#
#   scripts/kernel-test.sh            # needs root (or sudo), vcan, can-utils
#   SKIP_CAN=1 scripts/kernel-test.sh # kernels without CONFIG_CAN
#
# Expects release binaries in target/release and the probe object from
# scripts/build-probes.sh. Used by the `kernel` job in .github/workflows/ci.yml.
set -euo pipefail
cd "$(dirname "$0")/.."

BIN=${BIN:-target/release}
PROBES=${PROBES:-probes/target/bpfel-unknown-none/release/edge-probes}
SKIP_CAN=${SKIP_CAN:-0}
PORT=${PORT:-7171}
GW=00c0ffee0000c1c1
SUDO=""
[ "$(id -u)" -eq 0 ] || SUDO=sudo
WORK=$(mktemp -d)
STORE_PID=""
cleanup() {
  [ -n "$STORE_PID" ] && kill "$STORE_PID" 2>/dev/null || true
  [ "$SKIP_CAN" = 1 ] || $SUDO ip link del vcan0 2>/dev/null || true
  [ "${KEEP_WORK:-0}" = 1 ] || $SUDO rm -rf "$WORK"
}
trap cleanup EXIT

for f in "$BIN/edge-agent" "$BIN/edge-store" "$PROBES"; do
  [ -e "$f" ] || { echo "missing $f (build first)"; exit 1; }
done

if [ "$SKIP_CAN" != 1 ]; then
  if ! $SUDO modprobe vcan 2>/dev/null; then
    echo "vcan module missing, installing linux-modules-extra-$(uname -r)"
    $SUDO apt-get install -y -qq "linux-modules-extra-$(uname -r)" >/dev/null
    $SUDO modprobe vcan
  fi
  $SUDO ip link del vcan0 2>/dev/null || true
  $SUDO ip link add dev vcan0 type vcan
  $SUDO ip link set vcan0 mtu 72   # CAN FD
  $SUDO ip link set up vcan0
  CAN_IFACES='["vcan0"]'
else
  CAN_IFACES='[]'
fi

# An audited "service": python3 under another name, so the policy matches it
# by comm and nothing else on the machine.
ln -s "$(command -v python3)" "$WORK/audited-py"

cat > "$WORK/agent.toml" <<EOF
gateway_id = "$GW"
store_url = "ws://127.0.0.1:$PORT/ingest"
connect_allow = ["127.0.0.1", "::1"]

[probes]
path = "$PWD/$PROBES"
can_interfaces = $CAN_IFACES
can_egress = true
track_drops = true
audit_syscalls = true

[wal]
dir = "$WORK/wal"
fsync = false

[[policies]]
comm = "audited-py"
check_connect = true
syscalls = ["read"]
EOF

"$BIN/edge-store" --listen "127.0.0.1:$PORT" --data "$WORK/store" --no-fsync > "$WORK/store.log" 2>&1 &
STORE_PID=$!

RUN_FOR=${RUN_FOR:-25}
$SUDO env RUST_LOG=info "$BIN/edge-agent" -c "$WORK/agent.toml" --run-for "$RUN_FOR" > "$WORK/agent.log" 2>&1 &
AGENT_PID=$!

echo "waiting for the probes to attach"
for _ in $(seq 100); do
  grep -q "agent starting" "$WORK/agent.log" && grep -q "sys_enter auditor attached" "$WORK/agent.log" && break
  if ! kill -0 "$AGENT_PID" 2>/dev/null; then cat "$WORK/agent.log"; exit 1; fi
  sleep 0.1
done
grep -E "attached|layout" "$WORK/agent.log" || { cat "$WORK/agent.log"; exit 1; }
sleep 1

NO_SOCKET=$($SUDO "$BIN/edge-agent" --list-drop-reasons | awk '$2 == "NO_SOCKET" { print $1 }')
LO_IFINDEX=$(cat /sys/class/net/lo/ifindex)

if [ "$SKIP_CAN" != 1 ]; then
  echo "sending CAN traffic on vcan0"
  cansend vcan0 123#1122334455667788
  cansend vcan0 18FF00FE#0102030405060708
  cansend vcan0 1A0#R
  cansend vcan0 321##1.00112233445566778899AABBCCDDEEFF
  cangen vcan0 -g 1 -n 2000 -I 42A -L 8 -D i
fi

echo "sending 50 UDP datagrams to a closed port"
python3 - <<'EOF'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for i in range(50):
    s.sendto(b"x" * 32, ("127.0.0.1", 9))
EOF

echo "running the audited process"
"$WORK/audited-py" - <<'EOF'
import ctypes, socket, struct
# IPv4 through real sockets.
for addr in (("203.0.113.7", 4444), ("127.0.0.1", 9)):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setblocking(False)
    try:
        s.connect(addr)
    except OSError:
        pass
    s.close()
# IPv6 through connect(2) on an invalid fd: sys_enter sees the sockaddr even
# where the kernel has no IPv6 stack, and nothing leaves the machine.
libc = ctypes.CDLL(None, use_errno=True)
for host, port in (("2001:db8::7", 4444), ("::1", 9), ("::ffff:127.0.0.1", 9), ("::ffff:203.0.113.8", 4444)):
    sa = (struct.pack("<H", socket.AF_INET6) + struct.pack(">H", port) + b"\0" * 4
          + socket.inet_pton(socket.AF_INET6, host) + b"\0" * 4)
    buf = ctypes.create_string_buffer(sa, len(sa))
    libc.connect(-1, buf, len(sa))
EOF

echo "waiting for the agent to finish (--run-for $RUN_FOR)"
wait "$AGENT_PID" || { cat "$WORK/agent.log"; exit 1; }
sleep 2   # store commits the reorder window after 500 ms of silence

EXPECT_CAN=$([ "$SKIP_CAN" = 1 ] && echo 0 || echo 1) \
NO_SOCKET="$NO_SOCKET" LO_IFINDEX="$LO_IFINDEX" GW="$GW" PORT="$PORT" \
python3 - <<'EOF'
import json, os, sys, urllib.request

base = f"http://127.0.0.1:{os.environ['PORT']}/api"
gw = os.environ["GW"]
def get(path):
    with urllib.request.urlopen(base + path) as r:
        return json.load(r)

info = next(g for g in get("/gateways") if g["id"] == gw)
n = info["events"]
events = []
while len(events) < n:
    page = get(f"/gateways/{gw}/events?from={len(events)}&limit=1000")
    if not page:
        break
    events += page
state = get(f"/gateways/{gw}/state")["state"]
failures = []
def check(ok, what):
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        failures.append(what)

print(f"{n} events in the log, meta: {json.dumps(info['meta'])}")
check(len(events) == n, f"read all {n} events back")
check(info["pending"] == 0 and info["meta"]["late_events"] == 0, "everything committed, no late events")
check(info["meta"]["kernel_lost"] == 0, "no ring buffer reserve failures")
check(info["meta"]["shed"] == 0, "nothing shed or dropped at the edge")

kernel = [e for e in events if e["seq_id"] < (1 << 63)]
seqs = sorted(e["seq_id"] for e in kernel)
check(seqs == list(range(len(seqs))), f"kernel sequence ids contiguous from 0 ({len(seqs)} events)")
keys = [(e["epoch"], e["timestamp_ns"], e["seq_id"]) for e in events]
check(keys == sorted(keys) and len(set(keys)) == len(keys), "log strictly ordered by (epoch, ktime, seq)")

EFF, RTR, FD, EGRESS = 1, 2, 8, 16
can = [e for e in kernel if e["kind"] == 1]
def frames(code, egress):
    return [e for e in can if e["code"] == code and bool(e["flags"] & EGRESS) == egress]
if os.environ["EXPECT_CAN"] == "1":
    for egress in (False, True):
        d = "egress" if egress else "ingress"
        f = frames(0x123, egress)
        check(len(f) == 1 and f[0]["data"] == "1122334455667788" and not f[0]["flags"] & EFF,
              f"{d}: standard frame 0x123 with its 8 data bytes")
        f = frames(0x18FF00FE, egress)
        check(len(f) == 1 and f[0]["flags"] & EFF and f[0]["data"] == "0102030405060708",
              f"{d}: extended frame 0x18FF00FE flagged EFF")
        f = frames(0x1A0, egress)
        check(len(f) == 1 and f[0]["flags"] & RTR, f"{d}: remote frame 0x1A0 flagged RTR")
        f = frames(0x321, egress)
        check(len(f) == 1 and f[0]["flags"] & FD and f[0]["data"] == "00112233445566778899aabbccddeeff",
              f"{d}: CAN FD frame 0x321 with 16 data bytes")
        f = frames(0x42A, egress)
        check(len(f) == 2000, f"{d}: all 2000 cangen frames captured (got {len(f)})")
    check(any(k.startswith("EngineData.") for k in state["signals"]), "twin decoded EngineData signals via the DBC")
    lo = state["can"]
    check(any(int(k) != 0 for k in lo), "twin tracks vcan0 by ifindex")

drops = [e for e in kernel if e["kind"] == 2 and e["code"] == int(os.environ["NO_SOCKET"])
         and e["ifindex"] == int(os.environ["LO_IFINDEX"])]
check(len(drops) >= 50, f"kfree_skb: >= 50 NO_SOCKET drops on lo (got {len(drops)})")

alerts = [e for e in kernel if e["kind"] == 3]
mine = [e for e in alerts if bytes.fromhex(e["data"][:32]).rstrip(b"\0") == b"audited-py"]
check(len(mine) > 0, f"sys_enter: alerts for the audited process ({len(mine)})")
CONNECT_DENIED = 4
denied = [e for e in mine if e["flags"] & CONNECT_DENIED]
dests = sorted({e.get("dest") for e in denied})
check("203.0.113.7:4444" in dests, f"connect() to 203.0.113.7:4444 denied (denied: {dests})")
check("[2001:db8::7]:4444" in dests, "connect() to [2001:db8::7]:4444 denied")
check("[::ffff:203.0.113.8]:4444" in dests, "connect() to IPv4-mapped [::ffff:203.0.113.8]:4444 denied")
check(not {"127.0.0.1:9", "[::1]:9", "[::ffff:127.0.0.1]:9"} & set(dests), "allowlisted destinations not flagged")

kinds = sorted({a["kind"] if isinstance(a["kind"], str) else next(iter(a["kind"])) for a in state["derived"]["alerts"]})
print("twin alerts:", kinds)
check("SequenceGap" not in kinds and "KernelLoss" not in kinds, "no unexplained sequence gaps or kernel losses")

if failures:
    print(f"\n{len(failures)} check(s) failed")
    sys.exit(1)
print("\nall kernel checks passed")
EOF
