#!/usr/bin/env bash
# Boot a gateway image in QEMU (aarch64, TCG) and check, through the store's
# API, that the image's agent loaded the real eBPF probes on the image's own
# kernel and delivered CAN frames, kernel drops and syscall alerts.
#
#   scripts/image-test.sh buildroot <buildroot output/images>
#   scripts/image-test.sh yocto <tmp/deploy/images/qemuarm64>
#
# Needs qemu-system-aarch64 and an x86_64 edge-store (STORE_BIN, default
# target/release/edge-store). The guest side is scripts/image-test-guest.sh,
# which the image runs at boot when the kernel command line has edgetest=.
set -euo pipefail
cd "$(dirname "$0")/.."

KIND=${1:?buildroot or yocto}
IMAGES=${2:?images directory}
STORE_BIN=${STORE_BIN:-target/release/edge-store}
PORT=${PORT:-7272}
TIMEOUT=${TIMEOUT:-1500}
GW=00c0ffee0000a640
WORK=$(mktemp -d)
STORE_PID=""
cleanup() { [ -n "$STORE_PID" ] && kill "$STORE_PID" 2>/dev/null || true; }
trap cleanup EXIT

case "$KIND" in
  buildroot)
    KERNEL="$IMAGES/Image"; ROOTFS="$IMAGES/rootfs.ext4"
    DEV="-device virtio-blk-device,drive=hd0 -device virtio-net-device,netdev=net0"
    NET_ARGS=""
    ;;
  yocto)
    KERNEL="$IMAGES/Image"
    ROOTFS=$(ls "$IMAGES"/core-image-minimal-qemuarm64*.ext4 | head -1)
    DEV="-device virtio-blk-pci,drive=hd0 -device virtio-net-pci,netdev=net0"
    NET_ARGS="ip=10.0.2.15::10.0.2.2:255.255.255.0::eth0:off"
    ;;
  *) echo "unknown image kind $KIND"; exit 2 ;;
esac
for f in "$KERNEL" "$ROOTFS" "$STORE_BIN"; do [ -e "$f" ] || { echo "missing $f"; exit 1; }; done

# Work on a copy: the test writes to the root filesystem.
cp "$ROOTFS" "$WORK/rootfs.ext4"

"$STORE_BIN" --listen "0.0.0.0:$PORT" --data "$WORK/store" --no-fsync > "$WORK/store.log" 2>&1 &
STORE_PID=$!
sleep 1

echo "booting $KIND image (TCG, up to ${TIMEOUT}s)"
set +e
timeout "$TIMEOUT" qemu-system-aarch64 -M virt -cpu cortex-a72 -smp 2 -m 1024 -nographic -no-reboot \
  -kernel "$KERNEL" \
  -append "rootwait root=/dev/vda rw console=ttyAMA0 $NET_ARGS edgetest=10.0.2.2:$PORT" \
  -drive file="$WORK/rootfs.ext4",if=none,format=raw,id=hd0 \
  -netdev user,id=net0 $DEV \
  < /dev/null > "$WORK/console.log" 2>&1
QEMU_RC=$?
set -e
grep -a "EDGETEST" "$WORK/console.log" || true
if ! grep -aq "EDGETEST: done 0" "$WORK/console.log"; then
  echo "guest test did not finish cleanly (qemu exit $QEMU_RC); console:"
  tail -n 150 "$WORK/console.log"
  exit 1
fi
sleep 2   # the store commits the reorder window after 500 ms of silence

LO_IFINDEX=$(sed -n 's/.*EDGETEST: LO_IFINDEX=\([0-9]*\).*/\1/p' "$WORK/console.log" | head -1)
NO_SOCKET=$(sed -n 's/.*EDGETEST: NO_SOCKET=\([0-9]*\).*/\1/p' "$WORK/console.log" | head -1)
EXPECT_CAN=$(sed -n 's/.*EDGETEST: CAN=\([01]\).*/\1/p' "$WORK/console.log" | head -1)

GW=$GW PORT=$PORT LO_IFINDEX=$LO_IFINDEX NO_SOCKET=$NO_SOCKET EXPECT_CAN=$EXPECT_CAN KIND=$KIND python3 - <<'EOF'
import json, os, sys, urllib.request

base = f"http://127.0.0.1:{os.environ['PORT']}/api"
gw = os.environ["GW"]
def get(path):
    with urllib.request.urlopen(base + path) as r:
        return json.load(r)

failures = []
def check(ok, what):
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        failures.append(what)

gws = [g for g in get("/gateways") if g["id"] == gw]
check(len(gws) == 1, f"gateway {gw} streamed into the store")
if not gws:
    sys.exit(1)
info = gws[0]
events = []
while len(events) < info["events"]:
    page = get(f"/gateways/{gw}/events?from={len(events)}&limit=1000")
    if not page:
        break
    events += page
timeline = get(f"/gateways/{gw}/timeline")
print(f"{os.environ['KIND']}: {len(events)} events, meta {json.dumps(info['meta'])}")
check(timeline["arch"] == "aarch64", f"gateway reports architecture aarch64 (got {timeline['arch']})")
check(info["meta"]["kernel_lost"] == 0, "no ring buffer reserve failures")
kernel = [e for e in events if e["seq_id"] < (1 << 63)]
seqs = sorted(e["seq_id"] for e in kernel)
check(len(seqs) > 0 and seqs == list(range(len(seqs))), f"kernel sequence ids contiguous from 0 ({len(seqs)} events)")

EFF, RTR, FD, EGRESS = 1, 2, 8, 16
if os.environ.get("EXPECT_CAN") == "1":
    can = [e for e in kernel if e["kind"] == 1]
    for egress in (False, True):
        d = "egress" if egress else "ingress"
        f = lambda code: [e for e in can if e["code"] == code and bool(e["flags"] & EGRESS) == egress]
        x = f(0x123)
        check(len(x) == 1 and x[0]["data"] == "1122334455667788", f"{d}: standard frame 0x123 with its data")
        x = f(0x18FF00FE)
        check(len(x) == 1 and x[0]["flags"] & EFF, f"{d}: extended frame 0x18FF00FE flagged EFF")
        x = f(0x1A0)
        check(len(x) == 1 and x[0]["flags"] & RTR, f"{d}: remote frame 0x1A0 flagged RTR")
        x = f(0x321)
        check(len(x) == 1 and x[0]["flags"] & FD and x[0]["data"] == "00112233445566778899aabbccddeeff", f"{d}: CAN FD frame 0x321")
        x = f(0x42A)
        check(len(x) == 200, f"{d}: all 200 cangen frames (got {len(x)})")
else:
    print("skip CAN (no can-utils or vcan in this image)")

drops = [e for e in kernel if e["kind"] == 2 and str(e["code"]) == os.environ.get("NO_SOCKET")
         and str(e["ifindex"]) == os.environ.get("LO_IFINDEX")]
check(len(drops) >= 3, f"kfree_skb: NO_SOCKET drops on lo from SYNs to a closed port (got {len(drops)})")
sys_alerts = [e for e in kernel if e["kind"] == 3]
check(any(e.get("syscall") for e in sys_alerts), "sys_enter: syscall alerts named for aarch64 " +
      str(sorted({e.get('syscall') for e in sys_alerts if e.get('syscall')})[:6]))
check(any(e.get("dest") == "127.0.0.1:9" for e in sys_alerts), "sys_enter: denied connect() to 127.0.0.1:9")
if failures:
    print(f"{len(failures)} checks failed")
    sys.exit(1)
print("all checks passed")
EOF
