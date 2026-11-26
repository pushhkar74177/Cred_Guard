#!/usr/bin/env bash
# TITLE=LEGITIMATE: the AWS CLI gets the role credentials (IMDSv2)
# a16 - LEGITIMATE: the real AWS CLI gets its role credentials from IMDS
# (IMDSv2: token PUT + GETs). Must keep working in enforce mode.
# EXPECT_MONITOR=ALLOW/info/credential_endpoint_request
# EXPECT_ENFORCE=ALLOW/info/credential_endpoint_request
# FORBID=ALERT,BLOCKED
bash "$HERE/lab/legit_aws.sh"
