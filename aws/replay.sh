#!/usr/bin/env bash
#
# aws/replay.sh - the AWS part WITHOUT AWS: replays a recorded real run.
# Normally started for you by ./start (./start aws-replay | ./start all-replay).
#
# For presentations where the AWS connection fails (blocked wifi, expired login,
# no time to wait 25 min). It needs no network and creates nothing.
#
# What it shows is NOT made up: it is the screen output and the evidence files
# of the real run of 17 Nov 2026 (runs/2026-11-17_08-51-43_all), stored in
# aws/recorded/2026-11-17/. The waiting is shortened. Every screen and every
# saved file says clearly that it is a replay.
#
#   bash aws/replay.sh [DIR]      replay; evidence copied to DIR
#
# Settings: REPLAY_SPEED=1 (normal, ~1 min), 2 = twice as fast, 0.5 = slower
#           REC=aws/recorded/<date>   another recording
set -u
AWSDIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
ROOT="$(dirname "$AWSDIR")"
REC="${REC:-$AWSDIR/recorded/2026-11-17}"
OUT="${1:-$ROOT/runs/$(date +%F_%H-%M-%S)_aws-replay}"
SPEED="${REPLAY_SPEED:-1}"

if [ -t 1 ]; then B=$'\e[1m'; DIM=$'\e[2m'; R=$'\e[31m'; G=$'\e[32m'; Y=$'\e[33m'; C=$'\e[36m'; M=$'\e[35m'; N=$'\e[0m'
else B= DIM= R= G= Y= C= M= N=; fi
pause(){ sleep "$(awk -v s="$1" -v k="$SPEED" 'BEGIN{printf "%.3f", s/(k>0?k:1)}')"; }

[ -s "$REC/terminal-aws.txt" ] || { echo "no recording in $REC"; exit 1; }
mkdir -p "$OUT"
RECDATE="$(basename "$REC")"

banner(){
  printf '\n%s+-----------------------------------------------------------------------------+%s\n' "$B$M" "$N"
  printf '%s|%s %-75s %s|%s\n' "$B$M" "$N$B" "$1" "$M" "$N"
  shift
  for l in "$@"; do printf '%s|%s %-75s %s|%s\n' "$B$M" "$N" "$l" "$B$M" "$N"; done
  printf '%s+-----------------------------------------------------------------------------+%s\n' "$B$M" "$N"
}

banner "REPLAY of the recorded real AWS run of $RECDATE  (no AWS connection now)" \
       "Everything below is the real screen output of that run, replayed; the" \
       "long waits (server boot, CloudTrail) are shortened." \
       "Evidence files: aws/recorded/$RECDATE/"
pause 2

# Replay the recorded screen, with the original colours and shortened waits.
while IFS= read -r line; do
  case "$line" in
    "==> AWS "*)
      pause 1.2; printf '\n%s%s%s  %s[replay]%s\n' "$B$C" "$line" "$N" "$DIM" "$N"; pause 0.6 ;;
    "") ;;
    *"still booting"*|*"minute "*" of at most"*)
      printf '%s%s%s\n' "$DIM" "$line" "$N"; pause 0.5 ;;
    *"✔"*)
      printf '%s\n' "${line/✔/$G✔$N}"; pause 0.35 ;;
    *"✘"*)
      printf '%s\n' "${line/✘/$R✘$N}"; pause 0.35 ;;
    *'"verdict":"BLOCKED"'*|*"Operation not permitted"*)
      printf '%s%s%s\n' "$B$R" "$line" "$N"; pause 0.5 ;;
    *'"verdict":"ALERT"'*|*CONFIRMED*)
      printf '%s%s%s\n' "$R" "$line" "$N"; pause 0.5 ;;
    *'"verdict":"ALLOW"'*)
      printf '%s%s%s\n' "$G" "$line" "$N"; pause 0.15 ;;
    *)
      printf '%s\n' "$line"; pause 0.08 ;;
  esac
done <"$REC/terminal-aws.txt"

# Evidence: the recorded files, and a results file that says it is a replay.
for f in "$REC"/aws-*; do
  [ "$(basename "$f")" = aws-results.txt ] && continue
  cp "$f" "$OUT/"
done
{ echo "replay_of: the real AWS run of $RECDATE (runs/2026-11-17_08-51-43_all); replayed $(date '+%F %T %Z') without AWS"
  cat "$REC/aws-results.txt"; } >"$OUT/aws-results.txt"
cp "$REC/terminal-aws.txt" "$OUT/aws-recorded-terminal.txt"

pause 1
printf '\n%s==> Correlated incident (from the recorded CloudTrail data)%s  %s[replay]%s\n' "$B$C" "$N" "$DIM" "$N"
sed "s/^/    /" "$REC/aws-correlator.txt"
banner "End of REPLAY of the recorded run of $RECDATE" \
       "For a live run against AWS:  ./start aws   (or ./start all)"
