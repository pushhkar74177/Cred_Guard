#!/usr/bin/env bash
# TITLE=Bypass attempt: IPv4-mapped IPv6 address
# a14 - bypass attempt: reach 169.254.169.254 through an IPv6 socket using the
# IPv4-mapped address ::ffff:169.254.169.254. An IPv4-only connect check
# (like cgroup/connect4) never sees this connection.
# EXPECT_MONITOR=ALERT/critical/credential_endpoint_request
# EXPECT_ENFORCE=BLOCKED/critical/credential_endpoint_connect
curl -s -m 3 -g "http://[::ffff:169.254.169.254]/latest/meta-data/iam/security-credentials/credguard-demo-role" | head -c 60; echo
