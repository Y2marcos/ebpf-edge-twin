#!/usr/bin/env bash
# Generate CAN traffic with can-utils (apt install can-utils).
#   scripts/can-traffic.sh vcan0 10000   -> ~10,000 frames/s of random ids/payloads
#   scripts/can-traffic.sh vcan0 fd      -> CAN-FD frames, 64-byte payloads
set -euo pipefail
dev="${1:-vcan0}"
mode="${2:-1000}"
if [[ "$mode" == "fd" ]]; then
  exec cangen "$dev" -f -L 64 -g 1
fi
# cangen's gap is in milliseconds: rate = 1000 / gap.
gap=$(awk -v r="$mode" 'BEGIN { printf "%.3f", 1000 / r }')
echo "cangen $dev at ~${mode} frames/s (gap ${gap} ms)"
exec cangen "$dev" -g "$gap" -I r -L r -D r
