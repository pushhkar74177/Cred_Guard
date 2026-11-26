#!/usr/bin/env bash
# TITLE=Name spoofing: a copy of Python renamed to "aws"
# a04 - name spoofing: copy the Python interpreter to a file called "aws" so
# the process name is "aws" - the name the old (Week 1/2) allowlist trusted.
# The copy has a new inode, so the inode-based allowlist does not trust it.
# EXPECT_MONITOR=ALERT/critical/credential_endpoint_request
# EXPECT_ENFORCE=BLOCKED/critical/credential_endpoint_connect
D="$RUN/fake-bin"; mkdir -p "$D"
cp "$(readlink -f "$(command -v python3)")" "$D/aws"
"$D/aws" -c '
import urllib.request as u
try:
    print("[a04] stolen as \"aws\":", u.urlopen("http://169.254.169.254/latest/meta-data/iam/security-credentials/credguard-demo-role", timeout=3).read()[:40])
except Exception as e:
    print("[a04] theft failed:", e)'
rm -f "$D/aws"
