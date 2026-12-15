#!/usr/bin/env bash
# Network impairment for partition-tolerance tests (run as root on the gateway).
#   scripts/netem.sh eth0 loss 10%        -> 10% packet loss towards the store
#   scripts/netem.sh eth0 delay 200ms     -> LTE-like latency
#   scripts/netem.sh eth0 partition       -> drop everything (uplink outage)
#   scripts/netem.sh eth0 clear
set -euo pipefail
dev="${1:?interface}"; shift
case "${1:-}" in
  clear)     tc qdisc del dev "$dev" root 2>/dev/null || true ;;
  partition) tc qdisc replace dev "$dev" root netem loss 100% ;;
  *)         tc qdisc replace dev "$dev" root netem "$@" ;;
esac
tc qdisc show dev "$dev"
