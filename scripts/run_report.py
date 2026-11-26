#!/usr/bin/env python3
"""Write report.md for one ./start run: what ran, and what CredGuard saw.

Usage: run_report.py <run-folder>

The folder is filled by ./start with some of these files:
  info.txt            key: value lines (mode, date, machine, kernel, git, ...)
  build.log           output of make
  unit-tests.txt      output of make test
  agent.txt           the agent's start-up and shut-down messages (stderr)
  alerts.json         the agent's alerts, one JSON object per line   (live mode)
  watchdog.json       the watchdog's alerts                          (live mode)
  alerts-monitor.json, alerts-enforce.json                           (demo mode)
  attack-results.md   the attack-suite table                         (test mode)
  stress.txt          the stress-test output                         (test mode)
  terminal.txt        everything that was shown on screen
The report explains every alert in one plain sentence, groups identical
repeats, and lists the evidence files.
"""
import datetime as dt
import json
import os
import re
import sys
from collections import Counter

ENDPOINT = {"aws-imds": "the EC2 instance metadata service",
            "ecs-task-credentials": "the ECS task-credential endpoint",
            "eks-pod-identity": "the EKS Pod Identity agent"}


def read(folder, name):
    p = os.path.join(folder, name)
    return open(p, encoding="utf-8", errors="replace").read() if os.path.exists(p) else ""


def load_alerts(folder, name):
    out = []
    for line in read(folder, name).splitlines():
        if line.startswith("{"):
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return out


def local_time(ts):
    """Alert time (ISO, UTC) -> local wall-clock time hh:mm:ss.mmm."""
    try:
        t = dt.datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone()
        return t.strftime("%H:%M:%S.") + f"{t.microsecond // 1000:03d}"
    except ValueError:
        return ts


def who(a):
    if a.get("event") in ("agent_running", "agent_stopped"):
        return f"watchdog (agent pid {a.get('agent_pid', '?')})"
    proc, pid, exe = a.get("process", "?"), a.get("pid", a.get("agent_pid", "?")), a.get("exe", "")
    s = f"`{proc}` (pid {pid}"
    if exe and exe != proc:
        s += f", {exe}"
    if "trusted" in a:
        s += ", trusted" if a["trusted"] else ", not trusted"
    if a.get("taint"):
        s += f", tainted: {a['taint']}"
    return s + ")"


def what(a):
    """One plain-English sentence for an alert."""
    ev, v = a.get("event", ""), a.get("verdict", "")
    ep = ENDPOINT.get(a.get("endpoint", ""), a.get("endpoint", "a credential endpoint"))
    if ev == "credential_endpoint_request":
        return f"asked {ep} for `{a.get('http_path') or '?'}` ({a.get('method', '')}, IMDS {a.get('imds_version', '')})"
    if ev == "credential_endpoint_connect":
        return (f"tried to connect to {ep} ({a.get('dest', '')}); **the kernel refused the connection**"
                if v == "BLOCKED" else f"connected to {ep} ({a.get('dest', '')})")
    if ev == "credential_file_open":
        return f"opened the credential file `{a.get('file', '?')}`"
    if ev == "proc_environ_read":
        return f"read the environment variables of process {a.get('target_pid')} (`{a.get('target_exe', '')}`)"
    if ev == "process_memory_access":
        s = f"used `{a.get('syscall', '?')}` on the memory of process {a.get('target_pid')} (`{a.get('target_exe', '')}`)"
        return s + ("; **the kernel refused it**" if v == "BLOCKED" else "")
    if ev == "agent_tamper":
        if a.get("source") == "previous-agent-instance":
            return f"had sent {a.get('signal', 'a signal')} to the previous agent (reported from the kernel's pinned record)"
        s = f"sent {a.get('signal', 'BPF command ' + str(a.get('bpf_cmd', '')))} to the CredGuard agent"
        if a.get("signal") in ("SIGINT", "SIGTERM"):
            s += " (at the end of a run this is the normal stop — Ctrl-C — being recorded)"
        return s
    if ev == "agent_stopped":
        return f"watchdog: the agent's heartbeat stopped ({a.get('heartbeat_age_s', '?')} s old) — protection was off"
    if ev == "agent_running":
        return "watchdog: the agent's heartbeat is present (agent running)"
    return a.get("detail", ev)


def timeline(alerts):
    """Markdown table; identical consecutive alerts (same verdict, event,
    process and pid) are merged into one row with a count."""
    rows, prev = [], None
    for a in alerts:
        key = (a.get("verdict"), a.get("severity"), a.get("event"), a.get("process"), a.get("pid"))
        if prev and prev[0] == key:
            prev[1] += 1
            prev[3] = a
            continue
        prev = [key, 1, a, a]
        rows.append(prev)
    out = ["| # | Time | Verdict | Who | What happened | Why it matters | Detected after |",
           "|---|---|---|---|---|---|---|"]
    for i, (key, n, a, last) in enumerate(rows, 1):
        t = local_time(a.get("ts", ""))
        sev = a.get("severity", "")
        verdict = f"**{a.get('verdict', '')}** {sev}" + (f" ×{n}" if n > 1 else "")
        lat = a.get("latency_us")
        lat = "" if lat is None else (f"{lat} µs" if lat < 10000 else f"{lat / 1000:.0f} ms (batched)")
        sentence = what(a) + (f" — and {n - 1} more like it, until {local_time(last.get('ts', ''))}" if n > 1 else "")
        tech = a.get("technique", "")
        why = a.get("detail", "") + (f" (MITRE {tech})" if tech else "")
        out.append(f"| {i} | {t} | {verdict} | {who(a)} | {sentence} | {why} | {lat} |")
    return "\n".join(out)


def summary(alerts):
    c = Counter(a.get("verdict") for a in alerts)
    sev = Counter(a.get("severity") for a in alerts if a.get("verdict") == "ALERT")
    lines = [f"- **{len(alerts)} alerts** in total"]
    if c.get("BLOCKED"):
        lines.append(f"- **{c['BLOCKED']} BLOCKED** — the kernel refused the action (enforce mode)")
    if c.get("ALERT"):
        parts = ", ".join(f"{sev[s]} {s}" for s in ("critical", "high", "medium", "low") if sev.get(s))
        lines.append(f"- **{c['ALERT']} ALERT** — detected and reported ({parts})")
    if c.get("ALLOW"):
        lines.append(f"- **{c['ALLOW']} ALLOW** — legitimate access by a trusted program, let through")
    if c.get("TAMPER"):
        lines.append(f"- **{c['TAMPER']} TAMPER** — attempts to switch the agent off")
    lat = sorted(a["latency_us"] for a in alerts
                 if a.get("severity") == "critical" and isinstance(a.get("latency_us"), int))
    if lat:
        lines.append(f"- critical alerts reached the screen **{lat[len(lat) // 2]} µs** (median) after the kernel saw them "
                     f"(fastest {lat[0]} µs, slowest {lat[-1]} µs)")
    return "\n".join(lines)


def counters(agent_txt):
    m = re.findall(r"events=(\d+) received=(\d+) dropped=(\d+) wakeups=(\d+)", agent_txt)
    if not m:
        return ""
    e, r, d, w = m[-1]
    return (f"- agent counters at shut-down: {e} events made in the kernel, {r} received by the daemon, "
            f"**{d} lost**")


def main(folder):
    info = dict(l.split(": ", 1) for l in read(folder, "info.txt").splitlines() if ": " in l)
    mode = info.get("mode", "?")
    md = [f"# CredGuard run report — {info.get('started', '')} ({mode})", "",
          "Written automatically by `./start` at the end of the run. Everything below comes from "
          "the files in this folder (listed at the end); nothing was typed by hand.", "",
          "## Machine and code", "", "| | |", "|---|---|"]
    for k in ("started", "finished", "command", "user", "host", "kernel", "bpf_lsm", "compiler",
              "git_branch", "git_commit", "git_uncommitted_files"):
        if k in info:
            md.append(f"| {k.replace('_', ' ')} | {info[k]} |")

    md += ["", "## Steps", "", "| Step | Result |", "|---|---|"]
    build = read(folder, "build.log")
    if build or info.get("build"):
        md.append(f"| build (`make`) | {info.get('build', 'ok')}"
                  + (" — with warnings" if "warning" in build.lower() else ", no warnings") + " |")
    ut = read(folder, "unit-tests.txt")
    if ut:
        suites = re.findall(r"^(\S+)\s+(\d+) tests,\s+(\d+) checks, (\d+) failed", ut, re.M)
        t = sum(int(s[1]) for s in suites)
        ch = sum(int(s[2]) for s in suites)
        f = sum(int(s[3]) for s in suites)
        ok = "ALL UNIT TESTS PASSED" in ut
        md.append(f"| unit tests (`make test`) | {'passed' if ok else 'FAILED'}: {t} C tests, {ch} checks, {f} failed; "
                  f"correlator tests {'OK' if re.search(r'^correlator\s+OK', ut, re.M) else 'see unit-tests.txt'} |")
    agent = read(folder, "agent.txt")
    m = re.search(r"running in (\w+) mode \(BPF LSM ([^,]+)", agent)
    if m:
        md.append(f"| agent | started in **{m.group(1)}** mode, BPF LSM {m.group(2)} |")
    for line in agent.splitlines():
        if "trusted " in line:
            md.append(f"| allowlist | `{line.split('trusted', 1)[1].split()[0]}` trusted by its inode |")
        if "watching " in line:
            md.append(f"| watched file | `{line.split('watching', 1)[1].strip()}` |")

    # ---- live mode
    alerts = load_alerts(folder, "watchdog.json") + load_alerts(folder, "alerts.json")
    alerts.sort(key=lambda a: a.get("ts", ""))
    if alerts or mode.startswith("live"):
        md += ["", "## What CredGuard saw", "", summary(alerts), counters(agent), "",
               "## Timeline (every alert, oldest first)", "",
               "Identical alerts in a row (same process, same kind) are merged into one line with a count.", "",
               timeline(alerts) if alerts else "_No alerts: nothing touched a credential during this run._"]

    # ---- attack suite / demo: alerts of each mode (+ that mode's watchdog)
    for part in ("monitor", "enforce"):
        a = load_alerts(folder, f"alerts-{part}.json")
        if a:
            a += load_alerts(folder, f"watchdog-{part}.json")
            a.sort(key=lambda x: x.get("ts", ""))
            md += ["", f"## Every alert in {part.upper()} mode", "",
                   "What CredGuard printed while the attacks of this mode ran (the agent's own words, "
                   "turned into sentences).", "", summary(a), "", timeline(a)]

    # ---- AWS part
    aws = dict(l.split(": ", 1) for l in read(folder, "aws-results.txt").splitlines() if ": " in l)
    if aws:
        label = {
            "account": "AWS account (region)", "instance": "test server",
            "server_kernel": "server kernel | LSMs", "server_build": "build + unit tests on the server",
            "theft_alert_monitor": "MONITOR: CredGuard's alert for the real theft",
            "cloudwatch_delay": "alert searchable in CloudWatch Logs after",
            "enforce_attacker_sees": "ENFORCE: what the attacker got",
            "enforce_trusted_cli": "ENFORCE: the trusted AWS CLI still works",
            "stolen_keys_used_from": "stolen keys used from",
            "correlator_verdict": "correlator verdict (CloudTrail)",
            "theft_to_outside_use_s": "seconds from theft to first outside use",
            "guardduty": "GuardDuty (AWS's own detector)",
            "soak_false_alarms": "false alarms on the server during the wait",
            "destroyed": "lab destroyed at the end",
        }
        replay = aws.pop("replay_of", "")
        if replay:
            md += ["", "## The AWS part — REPLAY of a recorded real run", "",
                   f"**This run did not connect to AWS.** It replayed {replay}. The screen output and "
                   "the evidence files below come from that recorded run (`aws/recorded/`); no number was "
                   "changed. In that run:"]
        else:
            md += ["", "## The real AWS part", ""]
        md += ["A real EC2 server was created in the owner's AWS account with IMDSv1 allowed (the "
               "Capital One setting). Its real role credentials were stolen through the vulnerable "
               "app, used from this laptop (outside AWS), and CloudTrail was used to prove "
               "\"stolen here, used there\". Everything was destroyed afterwards.", "",
               "| | |", "|---|---|"]
        for k, v in aws.items():
            md.append(f"| {label.get(k, k)} | {v.replace('|', '/')} |")
        inc = read(folder, "aws-incident.json")
        if inc:
            try:
                j = json.loads(inc)
                md += ["", "**Incident built by the correlator:**", ""]
                s = j.get("stolen_here") or {}
                if s:
                    md.append(f"- stolen here: {s.get('time')} — `{s.get('process')}` (pid {s.get('pid')}, "
                              f"{s.get('exe')}) {s.get('verdict')} `{s.get('http_path')}`")
                for u in j.get("used_there", []):
                    md.append(f"- used there: {u.get('time')} — `{u.get('api')}` from {u.get('source_ip')}")
                for k, v in (j.get("timeline_s") or {}).items():
                    md.append(f"- {k.replace('_', ' ')}: {v} s")
            except json.JSONDecodeError:
                pass
        used = read(folder, "aws-stolen-keys-used.txt")
        if used:
            md += ["", "**What the attacker did with the stolen keys (from this laptop):**", "", "```", used.strip(), "```"]

    # ---- test mode
    ar = read(folder, "attack-results.md")
    if ar:
        res = re.search(r"\*\*(\d+) passed, (\d+) failed\.\*\*", ar)
        md += ["", "## Attack suite (`attacks/run_all.sh`)", "",
               f"**{res.group(1)} passed, {res.group(2)} failed.** Each attack script states the verdict it "
               "expects; a check passes only if CredGuard produced exactly that verdict.", ""]
        md += [l for l in ar.splitlines() if l.startswith("|")]
    st = read(folder, "stress.txt")
    if st:
        md += ["", "## Stress test (`scripts/stress.sh 10000`)", "", "```"]
        md += [l for l in st.splitlines() if not l.startswith("mode=")]
        md += ["```"]

    md += ["", "## Evidence files in this folder", "", "| File | What it is |", "|---|---|"]
    desc = {
        "report.md": "this report",
        "terminal.txt": "everything that was shown on the screen during the run",
        "info.txt": "machine, kernel, compiler, git commit, start and end time",
        "build.log": "output of `make` (the C build)",
        "unit-tests.txt": "output of `make test`",
        "agent.txt": "the agent's start-up lines (allowlist, watched files, mode) and shut-down counters",
        "alerts.json": "the agent's alerts exactly as it printed them (one JSON per line)",
        "watchdog.json": "the watchdog's alerts",
        "alerts-monitor.json": "the agent's raw alerts while the attacks ran in monitor mode",
        "alerts-enforce.json": "the agent's raw alerts while the attacks ran in enforce mode",
        "watchdog-monitor.json": "the watchdog's alerts in monitor mode",
        "watchdog-enforce.json": "the watchdog's alerts in enforce mode",
        "attack-results.md": "the attack-suite table",
        "stress.txt": "the stress-test output",
        "aws-results.txt": "AWS part: the key results (one per line)",
        "aws-ec2-results.txt": "AWS part: the test's own output on the server",
        "aws-ec2-alerts.json": "AWS part: CredGuard's raw alerts on the server",
        "aws-incident.json": "AWS part: the correlated incident (stolen here, used there)",
        "aws-correlator.txt": "AWS part: the correlator's summary",
        "aws-stolen-keys-used.txt": "AWS part: what the stolen keys could do from this laptop",
        "aws-soak.txt": "AWS part: false-alarm count on the server",
        "aws-server-build.txt": "AWS part: build and unit tests on the server",
        "aws-lab-outputs.json": "AWS part: ids and addresses of what OpenTofu created",
        "aws-tofu-init.log": "AWS part: OpenTofu init log",
        "aws-tofu-plan.log": "AWS part: OpenTofu dry-run plan",
        "aws-tofu-apply.log": "AWS part: OpenTofu create log",
        "aws-tofu-destroy.log": "AWS part: OpenTofu destroy log",
        "aws-recorded-terminal.txt": "AWS replay: the recorded screen output of the real run that was replayed",
    }
    # terminal.raw becomes terminal.txt (colours removed) right after this report
    files = {("terminal.txt" if f == "terminal.raw" else f) for f in os.listdir(folder)} | {"report.md"}
    for f in sorted(files):
        md.append(f"| `{f}` | {desc.get(f, '')} |")
    with open(os.path.join(folder, "report.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(md) + "\n")


if __name__ == "__main__":
    main(sys.argv[1])
