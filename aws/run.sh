#!/usr/bin/env bash
#
# aws/run.sh - the real-AWS part of CredGuard (Week 4), fully automatic.
# Normally started for you by ./start (./start aws | ./start all | ./start aws-check).
#
#   bash aws/run.sh check       is everything ready? tools, login, SSH key, OpenTofu,
#                               and a dry-run plan. Creates NOTHING.
#   bash aws/run.sh login       log in to AWS if needed (opens the browser)
#   bash aws/run.sh all [DIR]   the whole cloud test; results saved in DIR:
#        1 create the lab with OpenTofu (one weak EC2 server, role, bucket, CloudTrail, ...)
#        2 wait for the server's first boot, copy the code, build + unit-test it there
#        3 on the server: steal the REAL role credentials through the SSRF app
#          (monitor: alert + time until it is in CloudWatch), then the same in
#          enforce mode (blocked) while the trusted AWS CLI keeps working
#        4 "used there": this laptop uses the stolen keys, outside AWS
#        5 wait for CloudTrail; the correlator joins "stolen here" + "used there"
#        6 false alarms on the server while we waited (monitor-mode soak)
#        7 DESTROY everything - always, also after an error or Ctrl-C
#   bash aws/run.sh destroy     delete everything the lab created
#   bash aws/run.sh deploy | test | use-stolen | correlate     one step, on a lab that exists
#
# Settings (environment variables):
#   GUARDDUTY=1     also turn on GuardDuty (free 30-day trial) and wait for its finding
#   KEEP=1          do not destroy the lab at the end (remember: ./start aws-destroy)
#   AWS_YES=1       do not ask before creating the lab
#   CT_WAIT_MIN=20  longest wait for CloudTrail (minutes)
#   SSH_PORT=443    port used to reach the server (it listens on 22 and 443;
#                   443 gets through campus wifi that blocks 22)
#   SSH_CIDRS="1.2.3.4/32 5.6.7.0/24"   who may SSH in (default: the public IPs found now)
#   PROFILE=credguard  REGION=ap-south-1
set -u
AWSDIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
ROOT="$(dirname "$AWSDIR")"
TF="$AWSDIR/terraform"
CMD="${1:-check}"
PROFILE="${PROFILE:-credguard}"
REGION="${REGION:-ap-south-1}"
KEY="$HOME/.ssh/credguard_ed25519"
KH="$HOME/.ssh/credguard_known_hosts"      # the lab's own known_hosts (new server = new key)
CT_WAIT_MIN="${CT_WAIT_MIN:-20}"
SSH_PORT="${SSH_PORT:-443}"
GD="${GUARDDUTY:-0}"; GDVAR=false; [ "$GD" = 1 ] && GDVAR=true
APPLIED=0
CREDS=""

if [ -t 1 ]; then B=$'\e[1m'; DIM=$'\e[2m'; R=$'\e[31m'; G=$'\e[32m'; Y=$'\e[33m'; C=$'\e[36m'; N=$'\e[0m'
else B= DIM= R= G= Y= C= N=; fi
STEPN=0
step(){ STEPN=$((STEPN+1)); printf '\n%s==> AWS %d. %s%s\n' "$B$C" "$STEPN" "$*" "$N"; }
ok(){   printf '    %s✔%s %s\n' "$G" "$N" "$*"; }
warn(){ printf '    %s!%s %s\n' "$Y" "$N" "$*"; }
info(){ printf '    %s\n' "$*"; }
die(){  printf '    %s✘ %s%s\n' "$R" "$*" "$N"; exit 1; }
indent(){ sed -u "s/^/    ${1:-}/"; }

TOFU="$(command -v tofu || command -v terraform || true)"
tf(){ "$TOFU" -chdir="$TF" "$@"; }
tfo(){ tf output -raw "$1" 2>/dev/null; }
AWS(){ aws --profile "$PROFILE" --region "$REGION" "$@"; }
VARS=(-var "profile=$PROFILE" -var "region=$REGION" -var "enable_guardduty=$GDVAR")

# This laptop's public IPs. Campus networks send traffic out through several
# (two uplinks / NAT pool), so ask a few services a few times, in parallel.
my_ips(){
  local d; d="$(mktemp -d)"
  for i in 1 2 3; do
    for u in https://checkip.amazonaws.com https://api.ipify.org https://icanhazip.com https://ifconfig.me/ip; do
      curl -4 -s -m 15 "$u" >"$d/$i-${u//[^a-z]/}" 2>/dev/null &
    done
  done
  wait
  cat "$d"/* 2>/dev/null | tr -d ' \r' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | sort -u
  rm -rf "$d"
}
# -var ssh_cidrs=[...] for tofu apply (SSH_CIDRS overrides; empty = tofu finds one IP itself)
ssh_cidr_var(){
  local c=() x
  if [ -n "${SSH_CIDRS:-}" ]; then for x in $SSH_CIDRS; do c+=("\"$x\""); done
  else for x in $(my_ips); do c+=("\"$x/32\""); done; fi
  [ "${#c[@]}" -gt 0 ] && printf 'ssh_cidrs=[%s]' "$(IFS=,; echo "${c[*]}")"
}

# results file, read by scripts/run_report.py
OUT="${2:-$ROOT/runs/$(date +%F_%H-%M-%S)_aws-$CMD}"
res(){ [ -n "${OUT:-}" ] && echo "$1: $2" >>"$OUT/aws-results.txt"; }

# -------------------------------------------------------------- checks --
check_tools(){
  local missing=""
  for t in aws ssh scp rsync jq curl python3; do command -v "$t" >/dev/null || missing="$missing $t"; done
  [ -n "$TOFU" ] || missing="$missing opentofu"
  python3 -c 'import boto3' 2>/dev/null || missing="$missing python-boto3"
  [ -z "$missing" ] || die "missing:$missing  ->  sudo pacman -S --needed aws-cli-v2 opentofu python-boto3 jq rsync openssh"
  aws --version 2>&1 | grep -q 'aws-cli/2' || die "the AWS CLI must be version 2 (sudo pacman -S aws-cli-v2)"
  ok "tools: $(aws --version 2>&1 | cut -d' ' -f1), $(basename "$TOFU") $("$TOFU" version | head -1 | awk '{print $2}'), ssh, rsync, jq, boto3"
}

check_login(){
  if ! aws configure list-profiles 2>/dev/null | grep -qx "$PROFILE"; then
    warn "no AWS profile '$PROFILE' yet. One-time setup:"
    info "1. in a browser (aws.amazon.com): create the account, add MFA, Billing -> Budgets -> a \$5 monthly budget,"
    info "   IAM Identity Center -> a user for yourself with AdministratorAccess; note the access-portal URL"
    info "2. here: aws configure sso --profile $PROFILE   (SSO region and default region: $REGION)"
    if [ -t 0 ]; then
      read -r -p "    Run 'aws configure sso --profile $PROFILE' now? [y/N] " a
      [ "$a" = y ] || [ "$a" = Y ] || die "AWS profile missing"
      aws configure sso --profile "$PROFILE" || die "aws configure sso failed"
    else
      die "AWS profile missing (see above)"
    fi
  fi
  if ! AWS sts get-caller-identity >/dev/null 2>&1; then
    info "AWS login needed: running 'aws sso login --profile $PROFILE' (approve it in the browser)"
    aws sso login --profile "$PROFILE" || die "AWS login failed"
  fi
  ACCOUNT="$(AWS sts get-caller-identity --query Account --output text)" || die "AWS login failed"
  ok "logged in to AWS account $ACCOUNT, region $REGION (profile $PROFILE)"
}

check_key(){
  if [ ! -f "$KEY" ]; then
    ssh-keygen -q -t ed25519 -N "" -C credguard-lab -f "$KEY" && ok "created SSH key $KEY"
  else ok "SSH key $KEY"; fi
}

check_tofu(){
  tf init -input=false -no-color >"${OUT:-/tmp}/aws-tofu-init.log" 2>&1 || { cat "${OUT:-/tmp}/aws-tofu-init.log"; die "tofu init failed"; }
  tf validate -no-color >/dev/null || die "the Terraform files are invalid (tofu validate)"
  local n; n="$(tf state list 2>/dev/null | wc -l)"
  ok "OpenTofu ready ($TF), configuration valid; lab currently $( [ "$n" = 0 ] && echo 'not running (nothing in AWS)' || echo "RUNNING: $n resources")"
}

preflight(){ check_tools; check_login; check_key; check_tofu; }

# --------------------------------------------------------------- lab --
confirm(){
  [ "${AWS_YES:-0}" = 1 ] && return 0
  [ -t 0 ] || die "not a terminal: set AWS_YES=1 to create the AWS lab without asking"
  cat <<EOF

    ${B}This creates real resources in AWS account $ACCOUNT ($REGION):${N}
      one t3.micro Ubuntu server (IMDSv1 allowed on purpose), an IAM role, 2 S3 buckets,
      a CloudTrail trail, a CloudWatch log group$( [ "$GD" = 1 ] && echo ', GuardDuty (30-day free trial)').
    Cost: a few US cents for this ~25-minute test. Everything is DESTROYED at the end
    (also on error or Ctrl-C$( [ "${KEEP:-0}" = 1 ] && echo " - except: KEEP=1 is set!")).
EOF
  read -r -p "    Type yes to create it: " a
  [ "$a" = yes ] || die "cancelled - nothing was created"
}

load_lab(){
  IP="$(tfo public_ip)"; IID="$(tfo instance_id)"; BUCKET="$(tfo data_bucket)"
  [ -n "$IP" ] || die "no lab is running (create it with: bash aws/run.sh all)"
}

lab_up(){
  step "Creating the lab in AWS (OpenTofu apply, ~2-3 min)"
  rm -f "$KH"                     # a new server has a new host key
  APPLIED=1                       # from here on, exit always destroys
  local cv; cv="$(ssh_cidr_var)"
  [ -n "$cv" ] && info "${DIM}SSH (ports 22 and 443) allowed from: ${cv#ssh_cidrs=}${N}"
  tf apply -auto-approve -input=false -no-color "${VARS[@]}" ${cv:+-var "$cv"} 2>&1 | tee "$OUT/aws-tofu-apply.log" \
    | grep --line-buffered -E 'Creation complete|Apply complete|Error' | indent
  [ "${PIPESTATUS[0]}" -eq 0 ] || die "tofu apply failed (log: $OUT/aws-tofu-apply.log)"
  load_lab
  tf output -json >"$OUT/aws-lab-outputs.json"
  ok "server $IID at $IP; data bucket $BUCKET"
  res instance "$IID ($(tfo region), t3.micro, IMDSv1 allowed)"
}

lab_down(){
  step "Destroying the lab (nothing may be left running in AWS)"
  tf destroy -auto-approve -input=false -no-color "${VARS[@]}" 2>&1 | tee "${OUT:-/tmp}/aws-tofu-destroy.log" \
    | grep --line-buffered -E 'Destroy complete|Error' | indent
  local left; left="$(tf state list 2>/dev/null | wc -l)"
  if [ "$left" = 0 ]; then ok "everything deleted: 0 resources left in AWS"; res destroyed "yes, 0 resources left"
  else warn "$left resources still exist - run: ./start aws-destroy"; res destroyed "NO - $left resources left"; fi
  APPLIED=0
}

on_exit(){
  local rc=$?
  [ -n "$CREDS" ] && rm -f "$CREDS"
  if [ "$APPLIED" = 1 ]; then
    if [ "${KEEP:-0}" = 1 ]; then warn "KEEP=1: the lab is still running and costs money. Delete it with: ./start aws-destroy"
    else lab_down; fi
  fi
  exit "$rc"
}

# --------------------------------------------------------------- ssh --
SSHOPT=(-p "$SSH_PORT" -i "$KEY" -o UserKnownHostsFile="$KH" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10
        -o ServerAliveInterval=15 -o ServerAliveCountMax=4 -o BatchMode=yes -o LogLevel=ERROR)
lab_ssh(){ ssh "${SSHOPT[@]}" "ubuntu@$IP" "$@"; }

# The firewall only lets in the IP addresses this laptop had at "apply". Campus
# networks (several uplinks, carrier-grade NAT) change them; add new ones.
ensure_ssh_access(){
  local sg have me
  [ -n "${SSH_CIDRS:-}" ] && return 0
  sg="$(AWS ec2 describe-security-groups --filters Name=group-name,Values=credguard-lab \
        --query 'SecurityGroups[0].GroupId' --output text 2>/dev/null)" || return 0
  have="$(AWS ec2 describe-security-groups --group-ids "$sg" \
        --query "SecurityGroups[0].IpPermissions[?ToPort==\`$SSH_PORT\`].IpRanges[].CidrIp" --output text | tr '\t' '\n')"
  for me in $(my_ips); do
    echo "$have" | grep -qx "$me/32" && continue
    AWS ec2 authorize-security-group-ingress --group-id "$sg" --protocol tcp --port "$SSH_PORT" --cidr "$me/32" >/dev/null 2>&1 \
      && info "${DIM}(new public IP $me - allowed it in the lab firewall)${N}"
  done
}
retry_ssh(){ for i in 1 2 3; do lab_ssh "$@" && return 0; ensure_ssh_access; sleep 5; done; return 1; }

# ------------------------------------------------------------ steps --
deploy(){
  step "Waiting for the server's first boot (installs tools, enables BPF LSM, reboots once; ~4-8 min)"
  local t0=$SECONDS ready=0
  for i in $(seq 1 100); do
    if lab_ssh 'test -f /var/lib/credguard-ready && grep -qw bpf /sys/kernel/security/lsm' 2>/dev/null; then ready=1; break; fi
    [ $((i % 6)) = 0 ] && { info "${DIM}still booting... $(( (SECONDS-t0)/60 )) min $(( (SECONDS-t0)%60 )) s${N}"; ensure_ssh_access; }
    sleep 10
  done
  [ "$ready" = 1 ] || die "server not ready after 17 min; its log: ssh -p $SSH_PORT -i $KEY ubuntu@$IP 'sudo tail /var/log/cloud-init-output.log'"
  local k; k="$(lab_ssh 'echo "$(uname -r) | LSMs: $(cat /sys/kernel/security/lsm)"')"
  ok "server ready after $(( (SECONDS-t0)/60 )) min $(( (SECONDS-t0)%60 )) s: kernel $k"
  res server_kernel "$k"

  step "Copying CredGuard to the server and building it there (make vmlinux, make, make test)"
  rsync -az --delete --exclude build --exclude .git --exclude runs --exclude results/bench \
        --exclude aws/terraform/.terraform --exclude 'aws/terraform/*.tfstate*' \
        -e "ssh ${SSHOPT[*]}" "$ROOT/" "ubuntu@$IP:credguard-demo/" || die "copy failed"
  ok "code copied"
  retry_ssh 'cd credguard-demo && make vmlinux >/dev/null 2>&1 && make 2>&1 | grep -iE "warning|error"; make test 2>&1 | tail -5' \
    | tee "$OUT/aws-server-build.txt" | indent "[server] "
  grep -q "ALL UNIT TESTS PASSED" "$OUT/aws-server-build.txt" || die "build or unit tests failed on the server"
  ok "built and unit-tested on the server"
  res server_build "ok, unit tests passed"
}

server_test(){
  step "On the server: steal the REAL role credentials (monitor), CloudWatch time, then enforce"
  info "${DIM}runs aws/ec2_run.sh on the server; then leaves CredGuard running in monitor mode (false-alarm soak)${N}"
  retry_ssh "sudo bash credguard-demo/aws/ec2_run.sh $BUCKET" 2>&1 | indent "[server] "
  retry_ssh 'cat ec2-results.txt' >"$OUT/aws-ec2-results.txt" || die "no results from the server"
  CREDS="$(mktemp)"; chmod 600 "$CREDS"
  retry_ssh 'cat stolen-creds.json' >"$CREDS" || die "could not fetch the stolen credentials"
  retry_ssh 'sudo cat /var/log/credguard/alerts.json' >"$OUT/aws-ec2-alerts.json"
  local f="$OUT/aws-ec2-results.txt"
  res theft_alert_monitor "$(sed -n 's/^CredGuard: //p' "$f" | head -1)"
  res cloudwatch_delay "$(sed -n 's/^alert visible in CloudWatch Logs after: //p' "$f" | head -1)"
  res enforce_attacker_sees "$(sed -n 's/^attacker sees: //p' "$f" | head -1)"
  res enforce_trusted_cli "$(sed -n 's/^trusted aws CLI: //p' "$f" | head -1)"
  ok "results saved (aws-ec2-results.txt, aws-ec2-alerts.json)"
}

use_stolen(){
  step "\"Used there\": the attacker uses the stolen keys from THIS laptop (outside AWS)"
  [ -s "$CREDS" ] || die "no stolen credentials (run the server test first)"
  ( unset AWS_PROFILE AWS_DEFAULT_PROFILE
    export AWS_ACCESS_KEY_ID="$(jq -r .AccessKeyId "$CREDS")" AWS_SECRET_ACCESS_KEY="$(jq -r .SecretAccessKey "$CREDS")"
    export AWS_SESSION_TOKEN="$(jq -r .Token "$CREDS")" AWS_REGION="$REGION"
    export AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null
    echo "attacker at $(date -u +%FT%TZ) from IP $(curl -4 -s -m 15 https://checkip.amazonaws.com)"
    echo "\$ aws sts get-caller-identity";  aws sts get-caller-identity --query Arn --output text
    echo "\$ aws s3 ls s3://$BUCKET";        aws s3 ls "s3://$BUCKET"
    echo "\$ aws s3 cp s3://$BUCKET/customers.csv -"; aws s3 cp "s3://$BUCKET/customers.csv" - | head -3
  ) 2>&1 | tee "$OUT/aws-stolen-keys-used.txt" | indent
  rm -f "$CREDS"; CREDS=""
  res stolen_keys_used_from "$(sed -n 's/.* from IP //p' "$OUT/aws-stolen-keys-used.txt" | head -1) (this laptop, outside AWS)"
  ok "the stolen keys worked from outside AWS - exactly the Capital One story"
}

correlate(){
  step "Waiting for CloudTrail, then correlating \"stolen here\" with \"used there\" (usually 5-15 min)"
  local gdflag=() v="" t0=$SECONDS
  [ "$GD" = 1 ] && gdflag=(--guardduty)
  for m in $(seq 1 "$CT_WAIT_MIN"); do
    python3 "$AWSDIR/correlator/correlate.py" --alerts "$OUT/aws-ec2-alerts.json" --tofu-dir "$TF" \
        --profile "$PROFILE" "${gdflag[@]}" >"$OUT/aws-incident.json" 2>"$OUT/aws-correlator.txt"
    v="$(jq -r '.verdict // ""' "$OUT/aws-incident.json" 2>/dev/null)"
    local gdn; gdn="$(jq '.guardduty | length' "$OUT/aws-incident.json" 2>/dev/null || echo 0)"
    if [[ "$v" == CONFIRMED* ]] && { [ "$GD" != 1 ] || [ "${gdn:-0}" -gt 0 ]; }; then break; fi
    info "${DIM}minute $m of at most $CT_WAIT_MIN: ${v:-no answer yet}$( [ "$GD" = 1 ] && echo "; GuardDuty findings: ${gdn:-0}")${N}"
    sleep 60
  done
  indent <"$OUT/aws-correlator.txt"
  res correlator_verdict "$v"
  res theft_to_outside_use_s "$(jq -r '.timeline_s.theft_to_first_outside_use // "n/a"' "$OUT/aws-incident.json")"
  [ "$GD" = 1 ] && res guardduty "$(jq -r '[.guardduty[] | .type + " at " + .created] | join("; ") | if . == "" then "no finding within the wait" else . end' "$OUT/aws-incident.json")" \
                || res guardduty "not enabled (GUARDDUTY=1 turns it on)"
  if [[ "$v" == CONFIRMED* ]]; then ok "incident CONFIRMED after $(( (SECONDS-t0)/60 )) min (aws-incident.json)"
  else warn "CloudTrail did not show the outside use within $CT_WAIT_MIN min (verdict: ${v:-none}); CT_WAIT_MIN=30 waits longer"; fi
}

soak(){
  step "False alarms on the server while we waited (CredGuard ran in monitor mode)"
  retry_ssh 'sudo bash credguard-demo/aws/ec2_soak_report.sh' 2>&1 | tee "$OUT/aws-soak.txt" | indent "[server] "
  res soak_false_alarms "$(sed -n 's/^alerts that are not ALLOW\/info: //p' "$OUT/aws-soak.txt") alerts that are not ALLOW/info, $(sed -n 's/^soak running since: //p' "$OUT/aws-soak.txt" | head -1) until $(date '+%T %Z')"
  retry_ssh 'sudo cat /var/log/credguard/alerts.json' >"$OUT/aws-ec2-alerts.json"   # complete log
}

# ------------------------------------------------------------- main --
case "$CMD" in
  check|login|all|destroy|deploy|test|use-stolen|correlate) ;;
  -h|--help|help) sed -n '3,30p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
  *) echo "unknown command: $CMD (try: bash aws/run.sh help)"; exit 2 ;;
esac
[ "$CMD" = login ] || mkdir -p "$OUT"
case "$CMD" in
  login)
    check_tools; check_login ;;
  check)
    step "Checking that the AWS part is ready (creates nothing)"
    preflight
    tf plan -input=false -no-color "${VARS[@]}" >"$OUT/aws-tofu-plan.log" 2>&1 \
      && ok "dry run: $(grep -E '^Plan:|No changes' "$OUT/aws-tofu-plan.log" | head -1)" \
      || { tail -20 "$OUT/aws-tofu-plan.log"; die "tofu plan failed"; }
    ok "AWS part is ready: ./start aws (cloud only) or ./start all (local + cloud)" ;;
  destroy)
    check_tools; check_login; check_tofu; lab_down ;;
  all)
    trap on_exit EXIT; trap 'exit 130' INT TERM
    step "Getting ready"
    preflight
    res account "$ACCOUNT ($REGION)"
    confirm
    lab_up; deploy; server_test; use_stolen; correlate; soak
    lab_down ;;
  deploy|test|use-stolen|correlate)
    check_tools; check_login; load_lab
    case "$CMD" in
      deploy) deploy ;; test) server_test; use_stolen ;;
      use-stolen) die "use-stolen needs the credentials fetched by 'test' in the same run" ;;
      correlate) retry_ssh 'sudo cat /var/log/credguard/alerts.json' >"$OUT/aws-ec2-alerts.json"; correlate ;;
    esac ;;
esac
