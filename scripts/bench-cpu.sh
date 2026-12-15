#!/usr/bin/env bash
# CPU overhead benchmark (target: < 3% of one core at 10,000 CAN frames/s).
# Run as root on the gateway with the agent already running against vcan0/can0.
#   scripts/bench-cpu.sh vcan0 10000 30
set -euo pipefail
dev="${1:-vcan0}"; rate="${2:-10000}"; secs="${3:-30}"
pid=$(pidof edge-agent) || { echo "edge-agent is not running"; exit 1; }

sysctl -q kernel.bpf_stats_enabled=1
trap 'sysctl -q kernel.bpf_stats_enabled=0; kill $gen 2>/dev/null || true' EXIT
before=$(bpftool -j prog show | jq '[.[] | select(.name|test("can_|kfree_skb|sys_enter")) | {name, run_time_ns, run_cnt}]')

gap=$(awk -v r="$rate" 'BEGIN { printf "%.3f", 1000 / r }')
cangen "$dev" -g "$gap" -I r -L 8 -D r & gen=$!

echo "== user space (edge-agent) =="
pidstat -u -p "$pid" 1 "$secs" | tail -n 3

after=$(bpftool -j prog show | jq '[.[] | select(.name|test("can_|kfree_skb|sys_enter")) | {name, run_time_ns, run_cnt}]')
echo "== kernel side (per program, over the run) =="
jq -n --argjson a "$after" --argjson b "$before" --argjson s "$secs" '
  [$a[] as $x | ($b[] | select(.name == $x.name)) as $y |
   { name: $x.name,
     runs: ($x.run_cnt - $y.run_cnt),
     avg_ns: (if ($x.run_cnt - $y.run_cnt) > 0 then (($x.run_time_ns - $y.run_time_ns) / ($x.run_cnt - $y.run_cnt)) else 0 end),
     cpu_pct_of_one_core: ((($x.run_time_ns - $y.run_time_ns) / ($s * 1e9)) * 100) }]'
echo "== ring buffer losses (must stay 0) =="
bpftool map dump name STATS | head -n 20
