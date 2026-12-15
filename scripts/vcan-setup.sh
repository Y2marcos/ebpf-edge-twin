#!/usr/bin/env bash
# Create a virtual CAN interface for prototyping (QEMU, a laptop, CI runners
# with CONFIG_CAN_VCAN). Run as root.
set -euo pipefail
dev="${1:-vcan0}"
modprobe vcan 2>/dev/null || true
if ! ip link show "$dev" >/dev/null 2>&1; then
  ip link add dev "$dev" type vcan
fi
ip link set up "$dev"
# Allow CAN-FD frames too (MTU 72).
ip link set "$dev" mtu 72 2>/dev/null || true
ip -details link show "$dev"
