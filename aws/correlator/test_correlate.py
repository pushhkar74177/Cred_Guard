#!/usr/bin/env python3
"""Offline tests for aws/correlator/correlate.py (no AWS access needed).
Run: python3 -m unittest aws/correlator/test_correlate.py   (or: make test)"""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import correlate as c  # noqa: E402

IID = "i-0abc123def4567890"
ROLE_ARN = f"arn:aws:sts::111122223333:assumed-role/credguard-instance-role/{IID}"
IPS = {"13.200.1.10", "172.31.5.6"}

ALERTS = [
    '[credguard] running in MONITOR mode',
    json.dumps({"ts": "2026-11-19T10:00:00.100Z", "verdict": "ALERT", "severity": "low",
                "event": "credential_endpoint_request", "http_path": "/latest/meta-data/instance-id"}),
    json.dumps({"ts": "2026-11-19T10:00:01.000Z", "verdict": "ALERT", "severity": "critical",
                "event": "credential_endpoint_request", "process": "python3", "pid": 4242,
                "exe": "/usr/bin/python3.12", "http_path": "/latest/meta-data/iam/security-credentials/credguard-instance-role",
                "latency_us": 120}),
    json.dumps({"ts": "2026-11-19T10:00:05.000Z", "verdict": "ALLOW", "severity": "info",
                "event": "credential_endpoint_request", "process": "aws"}),
    json.dumps({"ts": "2026-11-19T10:00:06.000Z", "verdict": "ALERT", "severity": "critical",
                "event": "credential_file_open"}),
    "not json {",
]


def ct(time, ip, name="ListBuckets", source="s3.amazonaws.com", arn=ROLE_ARN):
    return {"eventTime": time, "sourceIPAddress": ip, "eventName": name, "eventSource": source,
            "userAgent": "aws-cli/2.x", "userIdentity": {"arn": arn, "accessKeyId": "ASIAEXAMPLE"}}


class TestCorrelate(unittest.TestCase):
    def test_theft_alerts_filters_and_sorts(self):
        t = c.theft_alerts(ALERTS)
        self.assertEqual(len(t), 1)                      # low, ALLOW, file and junk ignored
        self.assertEqual(t[0]["pid"], 4242)
        self.assertEqual(t[0]["_kind"], "credential-read")

    def test_blocked_counts_as_attempt(self):
        b = json.dumps({"ts": "2026-11-19T11:00:00Z", "verdict": "BLOCKED", "severity": "critical",
                        "event": "credential_endpoint_connect"})
        t = c.theft_alerts([b])
        self.assertEqual(t[0]["_kind"], "blocked")

    def test_session_matching(self):
        self.assertTrue(c.session_of(ct("x", "1.1.1.1"), IID))
        other = ct("x", "1.1.1.1", arn="arn:aws:sts::1:assumed-role/r/i-0ffffffffffffffff")
        self.assertFalse(c.session_of(other, IID))
        self.assertFalse(c.session_of({"userIdentity": {}}, IID))

    def test_inside_outside(self):
        recs = [ct("2026-11-19T10:00:30Z", "13.200.1.10"),                     # from the instance
                ct("2026-11-19T10:00:40Z", "cloudtrail.amazonaws.com"),        # AWS service
                ct("2026-11-19T10:03:00Z", "49.36.10.20", "GetObject"),        # laptop
                ct("2026-11-19T10:02:00Z", "49.36.10.20"),                     # laptop, earlier
                ct("2026-11-19T10:02:30Z", "49.36.10.20", arn="arn:aws:iam::1:user/admin")]
        inside, outside = c.classify_events(recs, IID, IPS)
        self.assertEqual(len(inside), 2)
        self.assertEqual([e["eventName"] for e in outside], ["ListBuckets", "GetObject"])  # sorted

    def test_incident_confirmed_with_timeline(self):
        thefts = c.theft_alerts(ALERTS)
        outside = [ct("2026-11-19T10:02:01Z", "49.36.10.20")]
        gd = [{"type": "X", "created": "2026-11-19T10:20:01Z"}]
        inc = c.build_incident(thefts, [], outside, IID, gd)
        self.assertTrue(inc["verdict"].startswith("CONFIRMED"))
        self.assertEqual(inc["timeline_s"]["theft_to_first_outside_use"], 120.0)
        self.assertEqual(inc["timeline_s"]["theft_to_guardduty_finding"], 1200.0)
        self.assertEqual(inc["stolen_here"]["exe"], "/usr/bin/python3.12")
        self.assertEqual(inc["used_there"][0]["source_ip"], "49.36.10.20")

    def test_incident_other_verdicts(self):
        thefts = c.theft_alerts(ALERTS)
        self.assertTrue(c.build_incident(thefts, [], [], IID)["verdict"].startswith("THEFT, NO USE"))
        self.assertTrue(c.build_incident([], [], [ct("2026-11-19T10:00:00Z", "8.8.8.8")], IID)
                        ["verdict"].startswith("SUSPICIOUS"))
        blocked = c.theft_alerts([json.dumps({"ts": "2026-11-19T11:00:00Z", "verdict": "BLOCKED",
                                              "severity": "critical", "event": "credential_endpoint_connect"})])
        self.assertTrue(c.build_incident(blocked, [], [], IID)["verdict"].startswith("PREVENTED"))
        self.assertTrue(c.build_incident([], [], [], IID)["verdict"].startswith("NOTHING"))

    def test_end_to_end_offline(self):
        with tempfile.TemporaryDirectory() as d:
            ap, ep = os.path.join(d, "a.json"), os.path.join(d, "e.json")
            with open(ap, "w") as f:
                f.write("\n".join(ALERTS))
            with open(ep, "w") as f:
                json.dump([ct("2026-11-19T10:05:00Z", "49.36.10.20")], f)
            import io
            from contextlib import redirect_stdout, redirect_stderr
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                rc = c.main(["--alerts", ap, "--events-file", ep, "--instance-id", IID,
                             "--instance-ip", "13.200.1.10"])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out.getvalue())["verdict"].startswith("CONFIRMED"))


if __name__ == "__main__":
    unittest.main()
