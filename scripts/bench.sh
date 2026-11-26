#!/usr/bin/env bash
#
# CredGuard overhead benchmark (Week 1 rewrite). Run as root.
#
#   sudo bash scripts/bench.sh [label] [requests] [rounds]
#     label    : name for the saved results (default "run"), e.g. week1
#     requests : timed requests per measurement (default 2000)
#     rounds   : how many times the whole matrix is repeated (default 3)
#
# Environment:
#   MODES="off monitor enforce"   agent modes to measure (default "off monitor")
#   AGENT_ARGS="..."              extra flags for build/credguard (e.g. --config)
#   BENCHES="v1 token v2 rr open" which measurements to run
#
# For every round and agent mode it runs the C client build/imds_bench, which
# is ONE long-running process timing each request (no curl start-up noise):
#   v1     GET instance-id              (IMDSv1 request)
#   token  PUT /latest/api/token        (IMDSv2 token fetch alone)
#   v2     token + GET                  (IMDSv2 worst case, new token each time)
#   rr     loopback TCP request/response, NOT metadata traffic
#          (shows what the agent costs ordinary traffic)
#   open   open()+close() of an ordinary file (cost of the file_open hook,
#          which every program in the system pays)
# and records, per phase, the kernel's own per-program cost (bpf_stats:
# run_time_ns / run_cnt) and the agent's CPU and memory.
#
# Noise control: the mock service, the client and the agent are pinned to three
# different performance cores (CPU_MOCK/CPU_BENCH/CPU_AGENT, default 2/4/6) and
# the CPU energy preference is set to "performance" for the run, then restored.
# On a hybrid CPU (P-cores + E-cores) unpinned processes otherwise migrate
# between fast and slow cores and the p99 values swing by 100 % between rounds.
#
# Raw data goes to results/bench/<label>.csv; the summary (p50/p99 per mode,
# spread between rounds, per-hook cost) is printed and saved to
# results/bench/<label>.md by scripts/bench_report.py.
set -u
HERE="$(cd "$(dirname "$0")/.." && pwd)"
LABEL="${1:-run}"
N="${2:-2000}"
ROUNDS="${3:-3}"
MODES="${MODES:-off monitor}"
BENCHES="${BENCHES:-v1 token v2 rr open}"
AGENT_ARGS="${AGENT_ARGS:-}"
RUN=/tmp/credguard-bench; mkdir -p "$RUN"
OUT="$HERE/results/bench"; mkdir -p "$OUT"
CSV="$OUT/$LABEL.csv"
BENCH="$HERE/build/imds_bench"
AGENT="$HERE/build/credguard"
CPU_MOCK="${CPU_MOCK:-2}"; CPU_BENCH="${CPU_BENCH:-4}"; CPU_AGENT="${CPU_AGENT:-6}"
EPP_FILES=(/sys/devices/system/cpu/cpu*/cpufreq/energy_performance_preference)
EPP_OLD=""

[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 1; }
[ -x "$BENCH" ] && [ -x "$AGENT" ] || { echo "build first: make"; exit 1; }

stop_agent(){
  if [ -f "$RUN/cg.pid" ]; then
    kill "$(cat "$RUN/cg.pid")" 2>/dev/null
    wait "$(cat "$RUN/cg.pid")" 2>/dev/null
    rm -f "$RUN/cg.pid"
  fi
}
cleanup(){
  stop_agent
  sysctl -q -w kernel.bpf_stats_enabled=0 2>/dev/null
  if [ -n "$EPP_OLD" ]; then for f in "${EPP_FILES[@]}"; do echo "$EPP_OLD" >"$f" 2>/dev/null; done; fi
  [ -f "$RUN/imds.pid" ] && kill "$(cat "$RUN/imds.pid")" 2>/dev/null
  ip addr del 169.254.169.254/32 dev lo 2>/dev/null
  rm -f "$RUN"/*.pid
}
trap cleanup EXIT

# Print "<prog_name> <run_cnt> <run_time_ns>" for every CredGuard program.
hook_snapshot(){
  bpftool prog show -j 2>/dev/null | python3 -c '
import json, sys
for p in json.load(sys.stdin):
    n = p.get("name", "")
    if n.startswith("cg_"):
        print(n, p.get("run_cnt", 0), p.get("run_time_ns", 0))'
}

# CPU time of a pid in nanoseconds (/proc/<pid>/schedstat, first field).
# Not utime+stime from /proc/<pid>/stat: those count 10 ms ticks, far too
# coarse for a phase that lasts ~0.1 s (the Week 1/2 CPU numbers had this flaw).
cpu_ns(){ awk '{print $1}' "/proc/$1/schedstat" 2>/dev/null || echo 0; }

start_agent(){   # $1 = monitor|enforce
  local flag=""; [ "$1" = enforce ] && flag="--enforce"
  taskset -c "$CPU_AGENT" stdbuf -oL "$AGENT" $flag $AGENT_ARGS >"$RUN/cg.log" 2>"$RUN/cg.err" &
  echo $! >"$RUN/cg.pid"
  sleep 1.5
  kill -0 "$(cat "$RUN/cg.pid")" 2>/dev/null || { echo "agent failed to start:"; cat "$RUN/cg.err"; exit 1; }
}

ip addr add 169.254.169.254/32 dev lo 2>/dev/null
if [ -w "${EPP_FILES[0]}" ]; then
  EPP_OLD="$(cat "${EPP_FILES[0]}")"
  for f in "${EPP_FILES[@]}"; do echo performance >"$f" 2>/dev/null; done
fi
taskset -c "$CPU_MOCK" python3 "$HERE/lab/mock_imds.py" --quiet >"$RUN/imds.log" 2>&1 & echo $! >"$RUN/imds.pid"
sleep 1.2
sysctl -q -w kernel.bpf_stats_enabled=1

echo "round,agent,bench,p50_us,p90_us,p99_us,mean_us,ops_per_s,errors,prog,hook_calls,hook_ns,agent_cpu_pct,agent_rss_kb" >"$CSV"

echo "CredGuard benchmark '$LABEL': $N requests x $ROUNDS rounds, modes: $MODES"
echo "kernel $(uname -r), $(nproc) CPUs, pinned mock/bench/agent to CPUs $CPU_MOCK/$CPU_BENCH/$CPU_AGENT, EPP was '${EPP_OLD:-n/a}'"
for r in $(seq 1 "$ROUNDS"); do
  for mode in $MODES; do
    [ "$mode" = off ] || start_agent "$mode"
    for b in $BENCHES; do
      before="$(hook_snapshot)"
      apid="$(cat "$RUN/cg.pid" 2>/dev/null || echo)"
      c0=0; [ -n "$apid" ] && c0=$(cpu_ns "$apid")
      t0=$(date +%s%N)
      line="$(taskset -c "$CPU_BENCH" "$BENCH" -m "$b" -n "$N" 2>&1)"
      t1=$(date +%s%N)
      after="$(hook_snapshot)"
      cpu=""; rss=""
      if [ -n "$apid" ]; then
        c1=$(cpu_ns "$apid")
        cpu=$(awk "BEGIN{printf \"%.2f\", ($c1-$c0)/($t1-$t0)*100}")
        rss=$(awk '/VmRSS/{print $2}' "/proc/$apid/status")
      fi
      get(){ echo "$line" | tr ' ' '\n' | awk -F= -v k="$1" '$1==k{print $2}'; }
      base="$r,$mode,$b,$(get p50_us),$(get p90_us),$(get p99_us),$(get mean_us),$(get ops_per_s),$(get errors)"
      # one CSV row per hook (delta of bpf_stats over this phase); "-" when agent off
      deltas="$(join <(echo "$before" | sort) <(echo "$after" | sort) 2>/dev/null |
                awk '{c=$4-$2; t=$5-$3; if (c>0) print $1, c, t}')"
      if [ -z "$deltas" ]; then
        echo "$base,-,0,0,$cpu,$rss" >>"$CSV"
      else
        echo "$deltas" | while read -r prog c t; do
          echo "$base,$prog,$c,$t,$cpu,$rss" >>"$CSV"
        done
      fi
      printf '  round %d %-8s %-6s %s\n' "$r" "$mode" "$b" "$line"
    done
    [ "$mode" = off ] || stop_agent
  done
done

echo
python3 "$HERE/scripts/bench_report.py" "$CSV" | tee "$OUT/$LABEL.md"
