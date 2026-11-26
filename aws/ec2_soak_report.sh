#!/usr/bin/env bash
# False-alarm soak report on the EC2 instance:
#   sudo bash credguard-demo/aws/ec2_soak_report.sh
# Counts the alerts the soak agent (systemd unit credguard-soak) produced since
# it started, grouped by verdict/severity/event/process, plus its CPU and memory.
set -u
LOG=/var/log/credguard/alerts.json
START=$(systemctl show credguard-soak -p ActiveEnterTimestamp --value)
PID=$(systemctl show credguard-soak -p MainPID --value)
echo "soak running since: $START"
since=$(date -u -d "$START" +%FT%T)
jq -r --arg s "$since" 'select(.ts >= $s) | [.verdict,.severity,.event,.process,(.exe//"")] | @tsv' "$LOG" \
  | sort | uniq -c | sort -rn
echo "alerts that are not ALLOW/info: $(jq -r --arg s "$since" 'select(.ts >= $s and .verdict != "ALLOW") | .ts' "$LOG" | wc -l)"
CG=$(pgrep -f "build/credguard --config" | head -1)
if [ -n "$CG" ]; then
  awk '{printf "agent CPU so far: %.1f s\n", $1/1e9}' "/proc/$CG/schedstat"
  ps -o etimes=,rss= -p "$CG" | awk '{printf "agent uptime %d s, RSS %.1f MB\n", $1, $2/1024}'
fi
