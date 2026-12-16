#!/bin/sh
# Boot-time test inside a gateway image (Buildroot or Yocto), run by
# scripts/image-test.sh in CI. Does nothing unless the kernel command line
# has edgetest=<store host:port>, so it is harmless in a normal boot.
#
# Loads the real eBPF probes with the image's agent, drives a virtual CAN
# bus, a closed TCP port and an audited process (busybox wget), streams it all
# to the store on the host, prints what it did, and powers off.
case "${1:-start}" in start) ;; *) exit 0 ;; esac
STORE=$(sed -n 's/.*edgetest=\([^ ]*\).*/\1/p' /proc/cmdline)
[ -n "$STORE" ] || exit 0

log() { echo "EDGETEST: $*" > /dev/console; }
finish() { log "done $1"; sync; poweroff -f; }

log "kernel $(uname -r) $(uname -m)"
[ -e /sys/kernel/btf/vmlinux ] || { log "FAIL: no /sys/kernel/btf/vmlinux"; finish 1; }
log "LO_IFINDEX=$(cat /sys/class/net/lo/ifindex)"
log "NO_SOCKET=$(edge-agent --list-drop-reasons | awk '$2 == "NO_SOCKET" { print $1 }')"

if command -v cansend >/dev/null && ip link add dev vcan0 type vcan 2>/dev/null; then
  ip link set vcan0 mtu 72
  ip link set up vcan0
  CAN='["vcan0"]'
  log "CAN=1"
else
  CAN='[]'
  log "CAN=0"
fi

cat > /tmp/edgetest.toml <<EOF
gateway_id = "00c0ffee0000a640"
store_url = "ws://$STORE/ingest"
connect_allow = ["10.0.2.2"]

[probes]
can_interfaces = $CAN
can_egress = true
track_drops = true
audit_syscalls = true

[wal]
dir = "/tmp/edge-wal"
fsync = false

[[policies]]
comm = "wget"
check_connect = true
syscalls = ["read"]
EOF

RUST_LOG=info edge-agent -c /tmp/edgetest.toml --run-for 120 > /tmp/agent.log 2>&1 &
AGENT=$!
i=0
until grep -q "sys_enter auditor attached" /tmp/agent.log; do
  i=$((i + 1))
  if [ $i -gt 180 ] || ! kill -0 $AGENT 2>/dev/null; then
    cat /tmp/agent.log > /dev/console
    log "FAIL: probes did not attach"
    finish 1
  fi
  sleep 1
done
grep -E "attached|layout|BTF" /tmp/agent.log | sed 's/^/EDGETEST: agent: /' > /dev/console
sleep 2

if [ "$CAN" != "[]" ]; then
  cansend vcan0 123#1122334455667788
  cansend vcan0 18FF00FE#0102030405060708
  cansend vcan0 1A0#R
  cansend vcan0 321##1.00112233445566778899AABBCCDDEEFF
  cangen vcan0 -g 5 -n 200 -I 42A -L 8 -D i
  log "sent CAN frames"
fi

# SYNs to a closed port: kfree_skb NO_SOCKET drops on lo, and the audited
# wget raises syscall and connect() alerts (127.0.0.1 is not allowed).
for _ in 1 2 3; do wget -q -T 2 -O /dev/null http://127.0.0.1:9/ 2>/dev/null; done
log "ran the audited process"

sleep 5
kill -INT $AGENT 2>/dev/null
wait $AGENT
RC=$?
tail -5 /tmp/agent.log | sed 's/^/EDGETEST: agent: /' > /dev/console
finish $RC
