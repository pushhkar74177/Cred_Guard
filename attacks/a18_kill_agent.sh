#!/usr/bin/env bash
# TITLE=kill -9 the agent (the watchdog must notice)
# a18 - kill -9 the agent. SIGKILL cannot be caught, so the agent cannot
# report it itself: the kernel writes the attempt to a pinned BPF map and the
# separate watchdog reports "agent stopped" plus who did it. Runs last.
# EXPECT_MONITOR=TAMPER/critical/agent_tamper
# EXPECT_ENFORCE=TAMPER/critical/agent_tamper
# LOG=watchdog
kill -9 "$AGENT_PID"
sleep 5   # watchdog: heartbeat is stale after 3 s
