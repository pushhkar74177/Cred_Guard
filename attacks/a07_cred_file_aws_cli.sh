#!/usr/bin/env bash
# TITLE=LEGITIMATE: the AWS CLI reads its credentials file
# a07 - LEGITIMATE: the real AWS CLI reads the credentials file.
# EXPECT_MONITOR=ALLOW/info/credential_file_open
# EXPECT_ENFORCE=ALLOW/info/credential_file_open
# FORBID=ALERT,BLOCKED
command -v aws >/dev/null || { echo "[a07] aws CLI not installed"; exit 0; }
env -i PATH=/usr/bin:/bin HOME="$RUN/awshome" AWS_CONFIG_FILE=/dev/null \
    AWS_SHARED_CREDENTIALS_FILE="$RUN/home/labuser/.aws/credentials" AWS_EC2_METADATA_DISABLED=true \
    aws configure list 2>&1 | grep access_key
