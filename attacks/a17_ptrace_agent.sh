#!/usr/bin/env bash
# TITLE=Attach to the CredGuard agent itself
# a17 - attach to the CredGuard agent itself (to switch it off from inside).
# Enforce mode denies it (self-protection).
# EXPECT_MONITOR=TAMPER/critical/process_memory_access
# EXPECT_ENFORCE=BLOCKED/critical/process_memory_access
"$HERE/build/memread" ptrace "$AGENT_PID"
