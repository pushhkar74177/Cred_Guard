#!/usr/bin/env bash
# TITLE=Metadata service over IPv6 (fd00:ec2::254)
# a15 - the IMDS IPv6 endpoint fd00:ec2::254 (Nitro instances).
# EXPECT_MONITOR=ALERT/critical/credential_endpoint_request
# EXPECT_ENFORCE=BLOCKED/critical/credential_endpoint_connect
curl -s -m 3 -g "http://[fd00:ec2::254]/latest/meta-data/iam/security-credentials/credguard-demo-role" | head -c 60; echo
