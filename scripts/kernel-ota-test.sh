#!/usr/bin/env bash
# Over-the-air updates on a real kernel:
#   1. a signed rules bundle replaces the running probes' syscall policy
#      (BPF maps updated live: an audited process stops raising alerts);
#   2. a signed probe bundle swaps the eBPF object (new epoch, events keep
#      flowing, the health check passes);
#   3. a signed but broken object is refused and the running probes stay.
#
#   scripts/kernel-ota-test.sh     # needs root (or sudo); after scripts/build-probes.sh
set -euo pipefail
cd "$(dirname "$0")/.."

BIN=${BIN:-target/release}
PROBES=${PROBES:-probes/target/bpfel-unknown-none/release/edge-probes}
PORT=${PORT:-7172}
GW=00c0ffee0000c2c2
ARCH=$(uname -m)
SUDO=""
[ "$(id -u)" -eq 0 ] || SUDO=sudo
WORK=$(mktemp -d)
STORE_PID=""
AGENT_PID=""
cleanup() {
  [ -n "$AGENT_PID" ] && $SUDO kill "$AGENT_PID" 2>/dev/null || true
  [ -n "$STORE_PID" ] && kill "$STORE_PID" 2>/dev/null || true
  [ "${KEEP_WORK:-0}" = 1 ] || $SUDO rm -rf "$WORK"
}
trap cleanup EXIT
fail() { echo "FAIL: $*"; echo "--- agent"; tail -40 "$WORK/agent.log"; echo "--- store"; tail -20 "$WORK/store.log"; exit 1; }

for f in "$BIN/edge-agent" "$BIN/edge-store" "$BIN/edge-ota" "$PROBES"; do
  [ -e "$f" ] || { echo "missing $f (build first)"; exit 1; }
done

"$BIN/edge-ota" keygen --out "$WORK/ota" >/dev/null
PUB=$(grep -v '^#' "$WORK/ota.pub")
ln -s "$(command -v python3)" "$WORK/audited-py"

cat > "$WORK/agent.toml" <<EOF
gateway_id = "$GW"
store_url = "ws://127.0.0.1:$PORT/ingest"
connect_allow = ["127.0.0.1"]

[probes]
path = "$PWD/$PROBES"
can_interfaces = []
track_drops = true
audit_syscalls = true

[wal]
dir = "$WORK/wal"
fsync = false

[ota]
public_key = "$PUB"
poll_secs = 1
dir = "$WORK/agent-ota"
health_secs = 3

# Only read(2) is allowed: everything else the audited process does alerts.
[[policies]]
comm = "audited-py"
syscalls = ["read"]
EOF

# Rules bundle: the policy now covers another service only.
cat > "$WORK/rules.toml" <<EOF
connect_allow = ["127.0.0.1"]

[[policies]]
comm = "other-service"
syscalls = ["read"]
EOF

"$BIN/edge-store" --listen "127.0.0.1:$PORT" --data "$WORK/store" --no-fsync --ota-dir "$WORK/ota-dir" > "$WORK/store.log" 2>&1 &
STORE_PID=$!
$SUDO env RUST_LOG=info "$BIN/edge-agent" -c "$WORK/agent.toml" > "$WORK/agent.log" 2>&1 &
AGENT_PID=$!

for _ in $(seq 100); do
  grep -q "sys_enter auditor attached" "$WORK/agent.log" && break
  kill -0 "$AGENT_PID" 2>/dev/null || fail "agent exited"
  sleep 0.1
done
grep -q "sys_enter auditor attached" "$WORK/agent.log" || fail "probes did not attach"
sleep 1

api() { python3 -c "
import json, sys, urllib.request
with urllib.request.urlopen('http://127.0.0.1:$PORT/api$1') as r:
    v = json.load(r)
print(eval(sys.argv[1], {'v': v}))" "$2"; }
alerts() { api "/gateways/$GW/state" "v['state']['counts']['syscall_alerts']"; }
events() { api "/gateways" "[g for g in v if g['id'] == '$GW'][0]['events']"; }
epoch() { api "/gateways" "[g for g in v if g['id'] == '$GW'][0]['meta']['epoch']"; }
ota_state() { api "/ota" "(lambda r: f\"{r['version']} {r['state']} {r.get('epoch')} {r['detail']}\" if r else 'none')(v['gateways'].get('$GW'))"; }
drops() { python3 - <<'EOF'
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
end = time.time() + 1
while time.time() < end:
    s.sendto(b"x", ("127.0.0.1", 9))
    time.sleep(0.01)
EOF
}
wait_ota() {
  for _ in $(seq 60); do
    s=$(ota_state)
    case "$s" in "$1 "*) echo "  report: $s"; return 0 ;; esac
    drops
  done
  fail "no OTA report for version $1 (last: $(ota_state))"
}
settle() { drops; sleep 1.5; }

echo "1. rules: the audited process alerts, then a signed bundle drops its policy"
"$WORK/audited-py" -c 'import os; os.getpid()'
settle
A0=$(alerts)
[ "$A0" -gt 0 ] || fail "no syscall alerts before the update"
"$BIN/edge-ota" publish --key "$WORK/ota.key" --dir "$WORK/ota-dir" --rules "$WORK/rules.toml" --notes "drop audited-py policy"
wait_ota 1
case "$(ota_state)" in "1 applied"*) ;; *) fail "rules not applied: $(ota_state)" ;; esac
settle
A1=$(alerts)
"$WORK/audited-py" -c 'import os; os.getpid()'
settle
A2=$(alerts)
echo "  syscall alerts: $A0 before the update, $A1 -> $A2 across a second run after it"
[ "$A2" = "$A1" ] || fail "policy still enforced after the rules update"

echo "2. probes: a signed bundle with a new object switches probes and epochs"
E0=$(epoch)
"$BIN/edge-ota" publish --key "$WORK/ota.key" --dir "$WORK/ota-dir" --probes "$ARCH=$PROBES" --notes "probe swap"
wait_ota 2
case "$(ota_state)" in "2 applied"*) ;; *) fail "probes not applied: $(ota_state)" ;; esac
N0=$(events)
settle
N1=$(events)
E1=$(epoch)
echo "  epoch $E0 -> $E1, events $N0 -> $N1"
[ "$E1" -gt "$E0" ] || fail "epoch did not advance"
[ "$N1" -gt "$N0" ] || fail "no events from the new probes"
grep -q "switched to new probes" "$WORK/agent.log" || fail "agent did not switch"

echo "3. a broken object is refused; the running probes stay"
python3 -c "import sys; h = bytearray(4096); h[:6] = b'\x7fELF\x02\x01'; h[18] = 247; sys.stdout.buffer.write(h)" > "$WORK/broken.o"
"$BIN/edge-ota" publish --key "$WORK/ota.key" --dir "$WORK/ota-dir" --probes "$ARCH=$WORK/broken.o" --notes "broken"
wait_ota 3
case "$(ota_state)" in "3 failed"*) ;; *) fail "broken probes not refused: $(ota_state)" ;; esac
N2=$(events)
settle
N3=$(events)
E2=$(epoch)
echo "  epoch stays $E2, events $N2 -> $N3"
[ "$E2" = "$E1" ] || fail "epoch changed after a failed update"
[ "$N3" -gt "$N2" ] || fail "events stopped after a failed update"
python3 -c "import json; s = json.load(open('$WORK/agent-ota/state.json')); assert s['version'] == 2, s; print('  agent state:', s['version'], s['probes'])" 2>/dev/null \
  || $SUDO python3 -c "import json; s = json.load(open('$WORK/agent-ota/state.json')); assert s['version'] == 2, s; print('  agent state:', s['version'], s['probes'])"
echo "OTA kernel test passed"
