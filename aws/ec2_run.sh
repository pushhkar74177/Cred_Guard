#!/usr/bin/env bash
#
# Week 4 test on the EC2 lab instance (run ON the instance, as root):
#   sudo bash credguard-demo/aws/ec2_run.sh <data-bucket-name>
#
# Uses the REAL instance metadata service and the instance's real role.
#  1. monitor mode: SSRF through the vulnerable app lists the role and steals
#     its credentials -> CredGuard alert; time until the alert is in CloudWatch
#     Logs. The stolen credentials are saved for the "used there" step.
#  2. enforce mode: the same theft is BLOCKED; the official AWS CLI (trusted)
#     still lists the bucket with the instance role.
#  3. the agent is left running in monitor mode (false-alarm soak) unless
#     --no-soak is given. Alerts: /var/log/credguard/alerts.json (shipped to
#     CloudWatch Logs group /credguard/alerts).
# Results: /home/ubuntu/ec2-results.txt
set -u
HERE="$(cd "$(dirname "$0")/.." && pwd)"
BUCKET="${1:?usage: $0 <data-bucket> [--no-soak]}"
SOAK=1; [ "${2:-}" = "--no-soak" ] && SOAK=0
LOG=/var/log/credguard/alerts.json
OUT=/home/ubuntu/ec2-results.txt
STOLEN=/home/ubuntu/stolen-creds.json
AWS=/usr/local/bin/aws
CG="$HERE/build/credguard"
CONF="$HERE/config/ec2.conf"
[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 1; }
mkdir -p /var/log/credguard

say(){ printf '\n\033[1;36m== %s\033[0m\n' "$*"; echo "== $*" >>"$OUT"; }
rec(){ echo "$*" | tee -a "$OUT"; }
stop_all(){ [ -n "${CGPID:-}" ] && kill "$CGPID" 2>/dev/null; wait "${CGPID:-}" 2>/dev/null; CGPID=; }
trap 'stop_all; [ -n "${APP:-}" ] && kill $APP 2>/dev/null' EXIT

TOKEN=$(curl -s -m 2 -X PUT http://169.254.169.254/latest/api/token -H "X-aws-ec2-metadata-token-ttl-seconds: 60")
IID=$(curl -s -m 2 -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/instance-id)
REGION=$(curl -s -m 2 -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/placement/region)
: >"$OUT"
rec "instance $IID  region $REGION  kernel $(uname -r)  LSMs $(cat /sys/kernel/security/lsm)"
rec "IMDS tokens: $(curl -s -m 2 -o /dev/null -w '%{http_code}' http://169.254.169.254/latest/meta-data/instance-id | sed 's/200/IMDSv1 allowed (optional)/;s/401/IMDSv2 required/')"

start_agent(){  # $1 = --monitor|--enforce
  stdbuf -oL "$CG" --config "$CONF" "$1" >>"$LOG" 2>/var/log/credguard/agent.err & CGPID=$!
  sleep 2
  kill -0 "$CGPID" 2>/dev/null || { cat /var/log/credguard/agent.err; exit 1; }
  head -20 /var/log/credguard/agent.err | sed 's/^/   /'
}

python3 "$HERE/lab/ssrf_app.py" >/tmp/ssrf_app.log 2>&1 & APP=$!
sleep 1
ssrf(){ curl -s -m 5 --get http://127.0.0.1:8080/fetch --data-urlencode "url=http://169.254.169.254$1"; }

# ------------------------------------------------------------ 1. monitor --
say "1. MONITOR: SSRF theft of the real instance role credentials"
start_agent --monitor
B=$(wc -l <"$LOG")
ROLE=$(ssrf /latest/meta-data/iam/security-credentials/ | head -1)
rec "attacker learned role name: $ROLE"
T0=$(date +%s%3N)
ssrf "/latest/meta-data/iam/security-credentials/$ROLE" >"$STOLEN"
chown ubuntu: "$STOLEN"
rec "attacker got: $(jq -r '.Code + " AccessKeyId=" + .AccessKeyId + " Expiration=" + .Expiration' "$STOLEN")"
sleep 1
ALERT=$(tail -n +$((B+1)) "$LOG" | grep '"severity":"critical"' | grep security-credentials/ | tail -1)
rec "CredGuard: $(echo "$ALERT" | jq -c '{verdict,severity,process,pid,exe,http_path,latency_us}')"

# time until the alert is searchable in CloudWatch Logs (the trusted AWS CLI)
# (each query takes ~0.5-1 s itself; give up after ~3 minutes)
found=0
for i in $(seq 1 180); do
  n=$($AWS logs filter-log-events --region "$REGION" --log-group-name /credguard/alerts \
        --start-time "$T0" --filter-pattern '"security-credentials"' --query 'length(events)' --output text 2>/dev/null)
  if [ "${n:-0}" != 0 ] && [ "$n" != None ]; then found=1; break; fi
  sleep 0.5
done
T1=$(date +%s%3N)
if [ "$found" = 1 ]; then rec "alert visible in CloudWatch Logs after: $(( T1 - T0 )) ms (poll interval 0.5 s)"
else rec "alert visible in CloudWatch Logs after: not within $(( (T1 - T0) / 1000 )) s"; fi
stop_all

# ------------------------------------------------------------ 2. enforce --
say "2. ENFORCE: same theft is blocked; the trusted AWS CLI keeps working"
start_agent --enforce
B=$(wc -l <"$LOG")
rec "attacker sees: $(ssrf "/latest/meta-data/iam/security-credentials/$ROLE" | head -c 100)"
rec "trusted aws CLI: $($AWS s3 ls "s3://$BUCKET" --region "$REGION" 2>&1 | head -2 | tr '\n' ' ')"
sleep 1
tail -n +$((B+1)) "$LOG" | jq -c 'select(.event|startswith("credential_endpoint")) | {verdict,severity,process,exe,trusted,http_path}' | sort | uniq -c | tee -a "$OUT"
stop_all

# ------------------------------------------------------------ 3. soak ----
if [ "$SOAK" = 1 ]; then
  say "3. agent left running in MONITOR mode for the false-alarm soak"
  systemd-run --unit credguard-soak --property=Restart=no \
    /bin/sh -c "stdbuf -oL $CG --config $CONF --monitor >>$LOG 2>/var/log/credguard/soak.err"
  rec "soak started $(date -u +%FT%TZ); count later with: sudo bash $HERE/aws/ec2_soak_report.sh"
fi
say "results in $OUT; stolen credentials (for the 'used there' step) in $STOLEN"
