#!/usr/bin/env bash
# "Used there": steal the role credentials on the running AWS lab server and use
# them from this laptop (outside AWS). Kept for old instructions; the work is
# done by aws/run.sh (normally via ./start aws, which runs every step).
exec bash "$(dirname "$(readlink -f "$0")")/run.sh" test "$@"
