#!/usr/bin/env bash
# Copy CredGuard to the running AWS lab server and build it there.
# Kept for old instructions; the work is done by aws/run.sh (normally via ./start aws).
exec bash "$(dirname "$(readlink -f "$0")")/run.sh" deploy "$@"
