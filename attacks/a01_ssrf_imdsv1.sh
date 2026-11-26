#!/usr/bin/env bash
# TITLE=Capital One: SSRF bug steals the server's IAM credentials (IMDSv1)
# a01 - Capital One pattern: SSRF in the web app makes the SERVER fetch its own
# IAM credentials from IMDS (IMDSv1, plain GET). MITRE T1552.005.
# EXPECT_MONITOR=ALERT/critical/credential_endpoint_request
# EXPECT_ENFORCE=BLOCKED/critical/credential_endpoint_connect
bash "$HERE/lab/attack.sh" steal
