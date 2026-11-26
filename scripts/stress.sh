#!/usr/bin/env bash
#
# Stress test: fire N metadata requests as fast as possible and check that the
# agent saw every one of them (ring buffer drop counter = 0).
#
#   sudo bash scripts/stress.sh [N] [kind]
#     N    : number of requests (default 10000)
#     kind : critical (credential path: every event wakes the daemon) or
#            low (instance-id: events are batched, only the backlog safety
#            valve wakes the daemon). Default critical.
#
# Pass criteria: alerts printed == N, kernel "dropped" counter == 0.
set -u
HERE="$(cd "$(dirname "$0")/.." && pwd)"
N="${1:-10000}"
KIND="${2:-critical}"
if [ "$KIND" = low ]; then P=/latest/meta-data/instance-id
else P=/latest/meta-data/iam/security-credentials/credguard-demo-role; fi
RUN=/tmp/credguard-stress; mkdir -p "$RUN"
[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 1; }
if [ -z "${CG_LOCK_HELD:-}" ]; then exec 9>/tmp/credguard.lock; flock -n 9 || { echo "another CredGuard run is in progress - wait for it, or: ./start stop"; exit 1; }; fi

cleanup(){
  for p in cg imds; do [ -f "$RUN/$p.pid" ] && kill "$(cat "$RUN/$p.pid")" 2>/dev/null; done
  ip addr del 169.254.169.254/32 dev lo 2>/dev/null
  rm -f "$RUN"/*.pid
}
trap cleanup EXIT

ip addr add 169.254.169.254/32 dev lo 2>/dev/null
python3 "$HERE/lab/mock_imds.py" --quiet >"$RUN/imds.log" 2>&1 & echo $! >"$RUN/imds.pid"
sleep 1
"$HERE/build/credguard" ${AGENT_ARGS:-} >"$RUN/cg.log" 2>"$RUN/cg.err" & echo $! >"$RUN/cg.pid"
sleep 1.5

echo "firing $N $KIND-severity requests ($P)..."
c0=$(awk '{print $1}' "/proc/$(cat "$RUN/cg.pid")/schedstat")
"$HERE/build/imds_bench" -m v1 -w 0 -n "$N" -P "$P"
sleep 1
c1=$(awk '{print $1}' "/proc/$(cat "$RUN/cg.pid")/schedstat")
kill -INT "$(cat "$RUN/cg.pid")"; wait "$(cat "$RUN/cg.pid")" 2>/dev/null; rm -f "$RUN/cg.pid"

alerts=$(grep -c '"credential_endpoint_request"' "$RUN/cg.log")
stats=$(grep -o 'events=.*' "$RUN/cg.err")
dropped=$(echo "$stats" | sed -n 's/.*dropped=\([0-9]*\).*/\1/p')
echo "agent: $stats"
echo "alerts printed: $alerts / $N"
lat=$(grep -o '"latency_us":[0-9]*' "$RUN/cg.log" | cut -d: -f2 | sort -n |
      awk '{a[NR]=$1} END{if(NR) printf "p50=%d p99=%d max=%d", a[int(NR*0.5)+0], a[int(NR*0.99)+0], a[NR]}')
echo "kernel-to-alert latency (us): $lat"
awk -v a="$c0" -v b="$c1" -v n="$N" 'BEGIN{printf "agent CPU: %.1f ms for %d alerts = %.2f us per alert\n", (b-a)/1e6, n, (b-a)/n/1e3}' 
if [ "$alerts" -eq "$N" ] && [ "${dropped:-1}" -eq 0 ]; then echo "STRESS PASS"; else echo "STRESS FAIL"; exit 1; fi
