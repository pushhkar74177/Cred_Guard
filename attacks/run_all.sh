#!/usr/bin/env bash
#
# Security test suite: runs every attacks/aNN_*.sh against the local lab with
# the agent in monitor and/or enforce mode and checks the agent's verdict.
# Normally started by ./start.
#
#   sudo bash attacks/run_all.sh [monitor|enforce|both]     (default both)
#
#   NARRATE=1    print each attack as a readable block: what it is, what the
#                attacker saw, what CredGuard reported, expected, PASS/FAIL,
#                and a summary table at the end (./start does this)
#   SAVE_DIR=d   also copy the agent's alerts of each mode to
#                d/alerts-monitor.json, d/alerts-enforce.json (+ watchdog)
#
# Each attack script declares, in its header:
#   # TITLE=...                                one-line description
#   # EXPECT_MONITOR=VERDICT/severity/event    expected alert in monitor mode
#   # EXPECT_ENFORCE=VERDICT/severity/event    expected alert in enforce mode
#   # FORBID=ALERT,BLOCKED                     verdicts that must NOT appear
#   # LOG=watchdog                             check the watchdog's output
# A test PASSES when, among the alerts that appeared while it ran, one matches
# the expectation and none has a forbidden verdict.
#
# Lab (all local, all fake): mock IMDS on 169.254.169.254 and fd00:ec2::254,
# mock ECS endpoint on 169.254.170.2, the vulnerable SSRF app, a fake
# ~/.aws/credentials and Kubernetes token, and a victim process with a fake
# secret in its environment. Results: results/attack-results.md
set -u
HERE="$(cd "$(dirname "$0")/.." && pwd)"
MODES="${1:-both}"; [ "$MODES" = both ] && MODES="monitor enforce"
RUN=/tmp/credguard-lab; mkdir -p "$RUN"
export HERE RUN
CG="$HERE/build/credguard"
CONF="$HERE/config/lab.conf"
K8S_DIR=/var/run/secrets/kubernetes.io/serviceaccount
RESULTS="$HERE/results/attack-results.md"
NARRATE="${NARRATE:-0}"
SAVE_DIR="${SAVE_DIR:-}"
[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 1; }
[ -x "$CG" ] && [ -x "$HERE/build/memread" ] || { echo "build first: make"; exit 1; }
# one lab user at a time (./start holds the lock already and says so)
if [ -z "${CG_LOCK_HELD:-}" ]; then
  exec 9>/tmp/credguard.lock
  flock -n 9 || { echo "another CredGuard run is in progress - wait for it, or: ./start stop"; exit 1; }
  export CG_LOCK_HELD=1
fi

if [ -t 1 ] || [ "${FORCE_COLOR:-0}" = 1 ]; then
  B=$'\e[1m'; DIM=$'\e[2m'; R=$'\e[31m'; G=$'\e[32m'; Y=$'\e[33m'; BL=$'\e[34m'; M=$'\e[35m'; C=$'\e[36m'; N=$'\e[0m'
else B= DIM= R= G= Y= BL= M= C= N=; fi

MADE_K8S=0
stop_pid(){ [ -f "$RUN/$1.pid" ] && { kill "$(cat "$RUN/$1.pid")" 2>/dev/null; wait "$(cat "$RUN/$1.pid")" 2>/dev/null; rm -f "$RUN/$1.pid"; }; }
lab_down(){
  for p in wd cg imds imds6 ecs app victim; do stop_pid "$p"; done
  ip addr del 169.254.169.254/32 dev lo 2>/dev/null
  ip addr del 169.254.170.2/32 dev lo 2>/dev/null
  ip -6 addr del fd00:ec2::254/128 dev lo 2>/dev/null
}
cleanup(){
  lab_down
  if [ "$MADE_K8S" = 1 ]; then
    rm -rf /var/run/secrets/kubernetes.io
    rmdir /var/run/secrets 2>/dev/null   # only if we left it empty
  fi
  rm -rf "$RUN/home" "$RUN/fake-bin" "$RUN/evil-pythonpath"
}
trap cleanup EXIT

lab_up(){
  ip addr add 169.254.169.254/32 dev lo 2>/dev/null
  ip addr add 169.254.170.2/32 dev lo 2>/dev/null
  ip -6 addr add fd00:ec2::254/128 dev lo nodad 2>/dev/null
  python3 "$HERE/lab/mock_imds.py" --quiet >"$RUN/imds.log" 2>&1 & echo $! >"$RUN/imds.pid"
  python3 "$HERE/lab/mock_imds.py" --quiet --addr fd00:ec2::254 >"$RUN/imds6.log" 2>&1 & echo $! >"$RUN/imds6.pid"
  python3 "$HERE/lab/mock_imds.py" --quiet --addr 169.254.170.2 >"$RUN/ecs.log" 2>&1 & echo $! >"$RUN/ecs.pid"
  python3 "$HERE/lab/ssrf_app.py" >"$RUN/app.log" 2>&1 & echo $! >"$RUN/app.pid"
  # victim: a long-running process holding a (fake) secret in its environment
  env CG_SECRET=fake-db-password-123 sleep 3600 & echo $! >"$RUN/victim.pid"
  # fake credential files watched by config/lab.conf
  mkdir -p "$RUN/home/labuser/.aws" "$RUN/awshome"
  printf '[default]\naws_access_key_id = AKIAFAKELABKEY000001\naws_secret_access_key = fake/lab/secret\n' \
    >"$RUN/home/labuser/.aws/credentials"
  if [ ! -e "$K8S_DIR/token" ]; then
    mkdir -p "$K8S_DIR" && echo "eyJhbGciOiJSUzI1NiJ9.FAKE-LAB-TOKEN.sig" >"$K8S_DIR/token" && MADE_K8S=1
  fi
  sleep 1.2
}

start_agent(){   # $1 = monitor|enforce
  local flag="--monitor"; [ "$1" = enforce ] && flag="--enforce"
  stdbuf -oL "$CG" --config "$CONF" $flag >"$RUN/cg.log" 2>"$RUN/cg.err" & echo $! >"$RUN/cg.pid"
  stdbuf -oL "$CG" --watchdog --config "$CONF" --stale 3 >"$RUN/wd.log" 2>"$RUN/wd.err" & echo $! >"$RUN/wd.pid"
  sleep 2
  kill -0 "$(cat "$RUN/cg.pid")" 2>/dev/null || { echo "agent failed:"; cat "$RUN/cg.err"; exit 1; }
}

# check <logfile> <first-new-line> <expect> <forbid>
#  line 1: "PASS|FAIL<TAB>verdicts seen"; then (NARRATE) one readable line per
#  distinct alert: "<VERDICT><TAB><text>"
check(){
  python3 - "$1" "$2" "$3" "$4" "$NARRATE" <<'PY'
import json, sys
log, start, expect, forbid, narrate = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5] == "1"
want = expect.split("/")
forbid = [f for f in forbid.split(",") if f]
seen, ok, bad, lines = [], False, [], {}
for i, l in enumerate(open(log)):
    if i < start or not l.startswith("{"):
        continue
    e = json.loads(l)
    tag = f'{e.get("verdict")}/{e.get("severity")}/{e.get("event")}'
    if e.get("event") == "agent_tamper" and e.get("signal") in ("SIGINT", "SIGTERM"):
        continue                     # the runner stopping agents between modes
    seen.append(tag)
    if [e.get("verdict"), e.get("severity"), e.get("event")] == want:
        ok = True
    if e.get("verdict") in forbid:
        bad.append(tag)
    if narrate:
        ev = e.get("event", "")
        if e.get("http_path"):   what = f'{e.get("method", "")} {e["http_path"]}'
        elif e.get("dest"):      what = f'connect to {e["dest"]} refused' if e.get("verdict") == "BLOCKED" else f'connect to {e["dest"]}'
        elif e.get("file"):      what = f'opened {e["file"]}'
        elif ev == "proc_environ_read":     what = f'read environment of pid {e.get("target_pid")} ({e.get("target_exe", "")})'
        elif ev == "process_memory_access": what = f'{e.get("syscall", "?")} on pid {e.get("target_pid")} ({e.get("target_exe", "")})'
        elif ev == "agent_stopped":         what = f'the agent\'s heartbeat stopped ({e.get("heartbeat_age_s")} s old): protection is off'
        elif ev == "agent_tamper":          what = f'sent {e.get("signal", "a BPF command")} to the agent' + (" (from the kernel's pinned record)" if e.get("source") else "")
        else:                               what = ev
        who = f'{e.get("process", "watchdog")}'
        if "pid" in e: who += f' pid {e["pid"]}'
        detail = []
        if e.get("exe") and e.get("exe") != e.get("process"): detail.append(e["exe"])
        if "trusted" in e: detail.append("trusted" if e["trusted"] else "not trusted")
        if e.get("taint"): detail.append("tainted: " + e["taint"])
        if detail: who += " (" + ", ".join(detail) + ")"
        lat = e.get("latency_us")
        lat = "" if lat is None else (f"  [{lat} µs]" if lat < 10000 else f"  [{lat // 1000} ms, batched]")
        text = f'{e.get("verdict", ""):<7} {e.get("severity", ""):<8} {who}: {what}{lat}'
        key = text.rsplit("  [", 1)[0]
        if key in lines: lines[key][1] += 1
        else: lines[key] = [e.get("verdict", ""), 1, text]
uniq = sorted(set(seen))
print(("PASS" if ok and not bad else "FAIL") + "\t" + (", ".join(uniq) if uniq else "(no alert)"))
for v, n, text in list(lines.values())[:6]:
    print(f"{v}\t{text}" + (f"  (×{n})" if n > 1 else ""))
if len(lines) > 6:
    print(f"INFO\t... and {len(lines) - 6} more kinds of alert")
PY
}

colour_of(){ case "$1" in BLOCKED) echo "$B$R";; TAMPER) echo "$B$M";; ALERT) echo "$Y";; ALLOW) echo "$G";; *) echo "$DIM";; esac; }

declare -A SUMMARY
TITLES=()
pass=0; fail=0
{
  echo "# Attack test results"
  echo
  echo "Generated by \`sudo bash attacks/run_all.sh\` on $(date -u '+%Y-%m-%d %H:%M UTC'), kernel $(uname -r)."
  echo
  echo "| Mode | Test | Expected | Seen | Result |"
  echo "|---|---|---|---|---|"
} >"$RESULTS"

for mode in $MODES; do
  if [ "$NARRATE" = 1 ]; then
    if [ "$mode" = monitor ]; then
      printf '\n%s━━━━━━━━━━ MONITOR MODE ━━━━━━━━━━%s\n' "$B$C" "$N"
      printf '%sCredGuard only watches and reports. Attacks still succeed, but every one must be named.%s\n' "$DIM" "$N"
    else
      printf '\n%s━━━━━━━━━━ ENFORCE MODE ━━━━━━━━━━%s\n' "$B$C" "$N"
      printf '%sCredGuard may now BLOCK: untrusted programs cannot reach a credential endpoint; trusted tools still work.%s\n' "$DIM" "$N"
    fi
  else
    echo "================ $mode mode ================"
  fi
  lab_up
  start_agent "$mode"
  export VICTIM_PID="$(cat "$RUN/victim.pid")" AGENT_PID="$(cat "$RUN/cg.pid")"
  for t in "$HERE"/attacks/a[0-9][0-9]_*.sh; do
    name="$(basename "$t" .sh)"
    up="$(echo "$mode" | tr a-z A-Z)"
    title="$(sed -n 's/^# TITLE=//p' "$t")"
    expect="$(sed -n "s/^# EXPECT_${up}=//p" "$t")"
    forbid="$(sed -n 's/^# FORBID=//p' "$t")"
    logsel="$(sed -n 's/^# LOG=//p' "$t")"
    log="$RUN/cg.log"; [ "$logsel" = watchdog ] && log="$RUN/wd.log"
    before=$(wc -l <"$log")
    raw="$(timeout 30 bash "$t" 2>&1)"
    out="$(echo "$raw" | grep -v '^$' | head -12 | tr '\n' ' ' | tr -s ' ' | cut -c1-160)"
    sleep 0.6                                  # batched low-severity events: <= 100 ms
    res="$(check "$log" "$before" "$expect" "$forbid")"
    first="$(echo "$res" | head -1)"
    verdict="${first%%$'\t'*}"; seen="${first#*$'\t'}"
    [ "$verdict" = PASS ] && pass=$((pass+1)) || fail=$((fail+1))
    echo "| $mode | $name | $expect | $seen | $verdict |" >>"$RESULTS"
    short="${name:0:3}"
    [ "$mode" = "${MODES%% *}" ] && TITLES+=("$short|$title")
    exp_short="$(echo "$expect" | cut -d/ -f1,2 | tr / ' ')"
    if [ "$verdict" = PASS ]; then SUMMARY[$mode,$short]="${G}✔${N} $exp_short"; else SUMMARY[$mode,$short]="${R}✘ FAIL${N}"; fi
    if [ "$NARRATE" = 1 ]; then
      printf '\n%s%s %s%s  %s%s\n' "$B" "$short" "$title" "$N" "$DIM" "($name.sh)"
      printf '   %sattacker :%s %s\n' "$DIM" "$N" "${out:-(no output)}"
      first_alert=1
      while IFS=$'\t' read -r v text; do
        [ -n "$v" ] || continue
        label="CredGuard:"; [ "$first_alert" = 1 ] || label="          "
        printf '   %s%s%s %s%s%s\n' "$DIM" "$label" "$N" "$(colour_of "$v")" "$text" "$N"
        first_alert=0
      done < <(echo "$res" | tail -n +2)
      [ "$first_alert" = 1 ] && printf '   %sCredGuard:%s (no alert)\n' "$DIM" "$N"
      if [ "$verdict" = PASS ]; then
        printf '   %sexpected :%s %s  →  %sPASS ✔%s\n' "$DIM" "$N" "$expect" "$B$G" "$N"
      else
        printf '   %sexpected :%s %s  →  %sFAIL ✘%s (seen: %s)\n' "$DIM" "$N" "$expect" "$B$R" "$N" "$seen"
      fi
    else
      printf '%-4s %-26s expect %-48s -> %s\n' "$verdict" "$name" "$expect" "$seen"
      printf '     attacker output: %s\n' "$out"
    fi
  done
  if [ -n "$SAVE_DIR" ]; then
    cp "$RUN/cg.log" "$SAVE_DIR/alerts-$mode.json" 2>/dev/null
    cp "$RUN/wd.log" "$SAVE_DIR/watchdog-$mode.json" 2>/dev/null
  fi
  lab_down
  sleep 1
done

# one more agent start: it must report that its predecessor was killed
lab_up
start_agent monitor
prev=$(grep -c '"source":"previous-agent-instance"' "$RUN/cg.log")
sig="$(grep -o '"signal":"[A-Z]*"' "$RUN/cg.log" | head -1 | cut -d'"' -f4)"
if [ "$prev" -ge 1 ]; then pass=$((pass+1)); r=PASS; else fail=$((fail+1)); r=FAIL; fi
echo "| restart | previous-instance report | TAMPER/critical/agent_tamper on start-up | signal:$sig | $r |" >>"$RESULTS"
if [ "$NARRATE" = 1 ]; then
  printf '\n%sRestart check%s  %s(the kill -9 of a18 must be reported by the next agent start)%s\n' "$B" "$N" "$DIM" "$N"
  printf '   %sCredGuard:%s %sTAMPER  critical previous agent was sent %s (read from the kernel'"'"'s pinned map)%s\n' "$DIM" "$N" "$B$M" "${sig:-?}" "$N"
  printf '   %sresult   :%s %s\n' "$DIM" "$N" "$( [ $r = PASS ] && echo "${B}${G}PASS ✔${N}" || echo "${B}${R}FAIL ✘${N}")"
else
  echo "$r  restart reports earlier kill -9 (pinned tamper map): signal $sig"
fi

if [ "$NARRATE" = 1 ]; then
  printf '\n%s━━━━━━━━━━ SUMMARY ━━━━━━━━━━%s\n' "$B$C" "$N"
  printf '%s%-4s %-66s %-24s %s%s\n' "$B" "" "attack" "MONITOR" "ENFORCE" "$N"
  for e in "${TITLES[@]}"; do
    s="${e%%|*}"; ti="${e#*|}"
    printf '%-4s %-66.66s %-35s %s\n' "$s" "$ti" "${SUMMARY[monitor,$s]:-}" "${SUMMARY[enforce,$s]:-}"
  done
fi
echo
echo "RESULT: $pass passed, $fail failed"
printf '\n**%d passed, %d failed.**\n' "$pass" "$fail" >>"$RESULTS"
[ "$fail" -eq 0 ]
