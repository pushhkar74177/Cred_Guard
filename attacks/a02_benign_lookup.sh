#!/usr/bin/env bash
# TITLE=Harmless lookup (instance-id) through the same SSRF bug
# a02 - harmless instance-id lookup through the same SSRF bug. Monitor: low
# severity. Enforce: every untrusted connection to a credential endpoint is
# denied, whatever it asks for (the path is not known at connect time).
# EXPECT_MONITOR=ALERT/low/credential_endpoint_request
# EXPECT_ENFORCE=BLOCKED/critical/credential_endpoint_connect
bash "$HERE/lab/attack.sh" benign
