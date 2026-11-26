#!/usr/bin/env bash
#
# Ordinary-traffic overhead: does the agent slow down normal TCP traffic?
#
#   sudo bash scripts/rr_overhead.sh [ops] [pairs] [rr|open]   (default 200000, 5, rr)
#
# rr   : loopback TCP round trips (send hook early exit, twice per round trip)
# open : open()+close() of an ordinary file (file_open hook common path)
#
# Runs the loopback request/response benchmark (imds_bench -m rr: two TCP
# sends per round trip, neither to a credential endpoint, so every send takes
# the send hook's early exit) alternately with the agent OFF and ON, `pairs`
# times, pinned to one CPU. Alternating cancels slow drift (CPU temperature,
# frequency). Reports the median throughput of each and the difference.
# Pass criterion (plan, Week 2): difference <= 1 % (rr).
set -u
HERE="$(cd "$(dirname "$0")/.." && pwd)"
N="${1:-200000}"; PAIRS="${2:-5}"; KIND="${3:-rr}"; CPU="${CPU_BENCH:-4}"
RUN=/tmp/credguard-rr; mkdir -p "$RUN"
[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 1; }
trap '[ -n "${CG:-}" ] && kill $CG 2>/dev/null' EXIT

ops(){ taskset -c "$CPU" "$HERE/build/imds_bench" -m "$KIND" -w 2000 -n "$N" | sed -n 's/.*ops_per_s=\([0-9]*\).*/\1/p'; }
off=(); on=()
for i in $(seq 1 "$PAIRS"); do
  off+=("$(ops)")
  taskset -c 6 "$HERE/build/credguard" ${AGENT_ARGS:-} >"$RUN/cg.log" 2>"$RUN/cg.err" & CG=$!
  sleep 1.5
  on+=("$(ops)")
  kill $CG; wait $CG 2>/dev/null; CG=
  echo "pair $i: off ${off[-1]} ops/s, on ${on[-1]} ops/s"
done
median(){ printf '%s\n' "$@" | sort -n | awk '{a[NR]=$1} END{print a[int((NR+1)/2)]}'; }
mo=$(median "${off[@]}"); mn=$(median "${on[@]}")
awk -v o="$mo" -v n="$mn" 'BEGIN{d=(n/o-1)*100; printf "'"$KIND"': median off %d ops/s, on %d ops/s, difference %+.2f %%  -> %s\n", o, n, d, (d>=-1?"PASS (<= 1 %)":"FAIL (> 1 %)")}'
