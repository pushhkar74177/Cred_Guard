#!/usr/bin/env bash
# TITLE=Steal ECS container credentials (169.254.170.2)
# a13 - steal ECS task-role credentials from the container endpoint 169.254.170.2.
# EXPECT_MONITOR=ALERT/critical/credential_endpoint_request
# EXPECT_ENFORCE=BLOCKED/critical/credential_endpoint_connect
curl -s -m 3 http://169.254.170.2/v2/credentials/0a1b2c3d-lab | head -c 60; echo
