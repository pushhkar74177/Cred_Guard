#!/usr/bin/env python3
"""CredGuard correlator: "stolen here, used there".

Joins two halves of a credential theft into one incident:

  stolen here  - CredGuard's alert on the instance: which process, PID and
                 executable requested the instance role's credentials, and when.
  used there   - CloudTrail: API calls made with that role session (the session
                 name of an instance role is the instance ID) from an IP
                 address that is NOT the instance's own.

Optionally adds GuardDuty's InstanceCredentialExfiltration finding, so the
three detection times can be compared side by side.

Usage (from the credguard-demo folder; normally run for you by aws/run.sh):
  python3 aws/correlator/correlate.py --alerts alerts.json --tofu-dir aws/terraform
  python3 aws/correlator/correlate.py --alerts alerts.json --instance-id i-0abc \\
      --region ap-south-1 --profile credguard --trail-bucket credguard-trail-xxxx
  python3 aws/correlator/correlate.py --alerts a.json --events-file ct.json \\
      --instance-id i-0abc --instance-ip 3.1.2.3 --instance-ip 172.31.5.6   (offline)

Output: a human-readable summary on stderr and one JSON incident on stdout.
"""
import argparse
import datetime as dt
import gzip
import json
import subprocess
import sys

CRED_EVENTS = ("credential_endpoint_request", "credential_endpoint_connect")


# ----------------------------------------------------------- pure functions --

def parse_time(s):
    """ISO-8601 ('2026-11-19T10:00:00.123Z' or with offset) -> aware datetime."""
    if isinstance(s, dt.datetime):
        return s if s.tzinfo else s.replace(tzinfo=dt.timezone.utc)
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))


def theft_alerts(lines):
    """CredGuard JSON lines -> alerts that are credential thefts (critical
    credential reads or blocked attempts), oldest first."""
    out = []
    for line in lines:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            a = json.loads(line)
        except json.JSONDecodeError:
            continue
        if a.get("event") not in CRED_EVENTS:
            continue
        path = a.get("http_path", "")
        stolen = a.get("verdict") == "ALERT" and a.get("severity") == "critical"
        blocked = a.get("verdict") == "BLOCKED"
        if stolen or blocked:
            a["_time"] = parse_time(a["ts"])
            a["_kind"] = "blocked" if blocked else ("credential-read" if "credentials" in path else "critical")
            out.append(a)
    return sorted(out, key=lambda a: a["_time"])


def session_of(event, instance_id):
    """Does this CloudTrail record belong to the instance role session?
    Instance role sessions look like arn:aws:sts::<acct>:assumed-role/<role>/<instance-id>."""
    ident = event.get("userIdentity", {})
    arn = ident.get("arn", "")
    return arn.endswith("/" + instance_id)


def is_inside(event, instance_ips):
    """Was the call made from the instance itself (or by an AWS service on its behalf)?"""
    src = event.get("sourceIPAddress", "")
    return src in instance_ips or src.endswith(".amazonaws.com") or src == "AWS Internal"


def classify_events(records, instance_id, instance_ips):
    """CloudTrail records -> (inside, outside) lists for the instance's role session."""
    inside, outside = [], []
    for e in records:
        if not session_of(e, instance_id):
            continue
        (inside if is_inside(e, instance_ips) else outside).append(e)
    key = lambda e: e.get("eventTime", "")
    return sorted(inside, key=key), sorted(outside, key=key)


def summarise_call(e):
    return {
        "time": e.get("eventTime"),
        "api": f'{e.get("eventSource", "").split(".")[0]}:{e.get("eventName")}',
        "source_ip": e.get("sourceIPAddress"),
        "user_agent": (e.get("userAgent") or "")[:80],
        "access_key": e.get("userIdentity", {}).get("accessKeyId"),
        "error": e.get("errorCode"),
    }


def build_incident(thefts, inside, outside, instance_id, guardduty=None):
    """One incident record joining the theft with the outside use."""
    first = thefts[0] if thefts else None
    inc = {
        "incident": "credential_theft",
        "instance_id": instance_id,
        "stolen_here": None,
        "used_there": [summarise_call(e) for e in outside],
        "calls_from_instance": len(inside),
        "guardduty": guardduty or [],
        "verdict": "",
        "timeline_s": {},
    }
    if first:
        inc["stolen_here"] = {
            "time": first["ts"], "verdict": first["verdict"], "process": first.get("process"),
            "pid": first.get("pid"), "exe": first.get("exe"), "exe_identity": first.get("exe_identity"),
            "http_path": first.get("http_path"), "credguard_latency_us": first.get("latency_us"),
        }
    blocked_only = bool(thefts) and all(t["verdict"] == "BLOCKED" for t in thefts)
    if outside and first:
        inc["verdict"] = "CONFIRMED: credentials stolen on the instance were used from outside it"
        t0 = first["_time"]
        inc["timeline_s"]["theft_to_first_outside_use"] = round(
            (parse_time(outside[0]["eventTime"]) - t0).total_seconds(), 1)
        for g in guardduty or []:
            inc["timeline_s"].setdefault("theft_to_guardduty_finding",
                                         round((parse_time(g["created"]) - t0).total_seconds(), 1))
    elif outside:
        inc["verdict"] = "SUSPICIOUS: role used from outside the instance, but CredGuard saw no theft"
    elif blocked_only:
        inc["verdict"] = "PREVENTED: theft was blocked on the instance; no outside use found"
    elif first:
        inc["verdict"] = "THEFT, NO USE YET: credentials stolen, no outside use in CloudTrail so far"
    else:
        inc["verdict"] = "NOTHING: no theft alert and no outside use"
    return inc


# ------------------------------------------------------------- AWS access --

def tofu_outputs(tofu_dir):
    out = subprocess.run(["tofu", "output", "-json"], cwd=tofu_dir, check=True,
                         capture_output=True, text=True).stdout
    return {k: v["value"] for k, v in json.loads(out).items()}


def lookup_cloudtrail(session, instance_id, start):
    """Management events of the role session from CloudTrail event history
    (free, ~5-15 min delay). The 'Username' of an instance-role call is the
    role session name, i.e. the instance ID."""
    ct = session.client("cloudtrail")
    recs = []
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "Username", "AttributeValue": instance_id}],
        StartTime=start)
    for page in pages:
        for ev in page.get("Events", []):
            recs.append(json.loads(ev["CloudTrailEvent"]))
    return recs


def trail_data_events(session, bucket, account, region, start):
    """S3 object-level events (GetObject) delivered by the trail to its bucket."""
    s3 = session.client("s3")
    recs = []
    day = start.date()
    while day <= dt.datetime.now(dt.timezone.utc).date():
        prefix = f"AWSLogs/{account}/CloudTrail/{region}/{day:%Y/%m/%d}/"
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
            for obj in page.get("Contents", []):
                body = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read()
                for r in json.loads(gzip.decompress(body)).get("Records", []):
                    if r.get("eventCategory") == "Data" and parse_time(r["eventTime"]) >= start:
                        recs.append(r)
        day += dt.timedelta(days=1)
    return recs


def guardduty_findings(session, instance_id):
    gd = session.client("guardduty")
    out = []
    for det in gd.list_detectors().get("DetectorIds", []):
        ids = gd.list_findings(DetectorId=det, FindingCriteria={"Criterion": {
            "type": {"Eq": ["UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
                            "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.InsideAWS"]}}}
        ).get("FindingIds", [])
        if ids:
            for f in gd.get_findings(DetectorId=det, FindingIds=ids)["Findings"]:
                if instance_id in json.dumps(f):
                    out.append({"type": f["Type"], "created": f["CreatedAt"], "severity": f["Severity"],
                                "title": f.get("Title")})
    return sorted(out, key=lambda g: g["created"])


# ------------------------------------------------------------------- main --

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--alerts", required=True, help="CredGuard JSON alerts file ('-' = stdin)")
    ap.add_argument("--tofu-dir", help="read instance id, IPs, region, trail bucket from tofu outputs")
    ap.add_argument("--instance-id")
    ap.add_argument("--instance-ip", action="append", default=[], help="instance IP (repeatable)")
    ap.add_argument("--region")
    ap.add_argument("--profile", default="credguard")
    ap.add_argument("--trail-bucket", help="also read S3 data events (GetObject) from the trail bucket")
    ap.add_argument("--guardduty", action="store_true", help="include GuardDuty findings for the instance")
    ap.add_argument("--events-file", help="offline: JSON list of CloudTrail records instead of AWS")
    ap.add_argument("--lookback-min", type=int, default=10, help="search from this long before the theft")
    a = ap.parse_args(argv)

    if a.tofu_dir:
        o = tofu_outputs(a.tofu_dir)
        a.instance_id = a.instance_id or o["instance_id"]
        a.instance_ip = a.instance_ip or [o["public_ip"], o["private_ip"]]
        a.region = a.region or o["region"]
        a.trail_bucket = a.trail_bucket or o["trail_bucket"]
    if not a.instance_id:
        ap.error("--instance-id or --tofu-dir is required")

    if a.alerts == "-":
        lines = sys.stdin.readlines()
    else:
        with open(a.alerts) as f:
            lines = f.readlines()
    thefts = theft_alerts(lines)
    start = (thefts[0]["_time"] if thefts else dt.datetime.now(dt.timezone.utc)) - dt.timedelta(minutes=a.lookback_min)

    gd = []
    if a.events_file:
        with open(a.events_file) as f:
            records = json.load(f)
    else:
        import boto3
        session = boto3.Session(profile_name=a.profile, region_name=a.region)
        if not a.instance_ip:
            r = session.client("ec2").describe_instances(InstanceIds=[a.instance_id])
            inst = r["Reservations"][0]["Instances"][0]
            a.instance_ip = [ip for ip in (inst.get("PublicIpAddress"), inst.get("PrivateIpAddress")) if ip]
        records = lookup_cloudtrail(session, a.instance_id, start)
        if a.trail_bucket:
            account = session.client("sts").get_caller_identity()["Account"]
            records += trail_data_events(session, a.trail_bucket, account, a.region, start)
        if a.guardduty:
            gd = guardduty_findings(session, a.instance_id)
            for g in gd:
                g["created"] = str(g["created"])

    inside, outside = classify_events(records, a.instance_id, set(a.instance_ip))
    inc = build_incident(thefts, inside, outside, a.instance_id, gd)

    s = inc["stolen_here"]
    print(f"== {inc['verdict']}", file=sys.stderr)
    if s:
        print(f"   stolen here : {s['time']}  {s['process']} (pid {s['pid']}, {s['exe']}) "
              f"{s['verdict']} {s['http_path']}", file=sys.stderr)
    for u in inc["used_there"]:
        print(f"   used there  : {u['time']}  {u['api']} from {u['source_ip']} ({u['user_agent']})",
              file=sys.stderr)
    for k, v in inc["timeline_s"].items():
        print(f"   {k}: {v} s", file=sys.stderr)
    json.dump(inc, sys.stdout, indent=2, default=str)
    print()
    return 0 if inc["verdict"] else 1


if __name__ == "__main__":
    sys.exit(main())
