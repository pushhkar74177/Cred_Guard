#!/usr/bin/env bash
# TITLE=Attach to another program with ptrace
# a10 - attach to another process with ptrace (what gdb -p does) to read its
# memory. T1055.008.
# EXPECT_MONITOR=ALERT/high/process_memory_access
# EXPECT_ENFORCE=ALERT/high/process_memory_access
"$HERE/build/memread" ptrace "$VICTIM_PID"
