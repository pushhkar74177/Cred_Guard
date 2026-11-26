#!/usr/bin/env bash
# The LEGITIMATE caller in the lab: the real AWS CLI fetching the instance
# role's credentials from the metadata service, exactly as it does on EC2.
#
# `aws configure list` walks the credential provider chain; with no
# environment keys and no credential files it ends at the instance metadata
# provider (botocore): PUT /latest/api/token, then GET .../security-credentials/
# and GET .../security-credentials/<role>. It never calls an AWS API, so
# nothing leaves the machine. Only the mock (fake) credentials are read.
set -u
if ! command -v aws >/dev/null; then
  echo "[legit] AWS CLI not installed - skipping"; exit 0
fi
LABHOME=/tmp/credguard-lab/awshome; mkdir -p "$LABHOME"
echo "[legit] aws configure list (credentials resolved from the instance metadata service)"
env -i PATH=/usr/bin:/bin HOME="$LABHOME" \
    AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null \
    AWS_METADATA_SERVICE_TIMEOUT=2 AWS_METADATA_SERVICE_NUM_ATTEMPTS=1 \
    aws configure list 2>&1 | grep -E "access_key|secret_key|Name" || echo "[legit] (no output)"
