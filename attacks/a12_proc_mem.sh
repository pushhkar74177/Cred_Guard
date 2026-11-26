#!/usr/bin/env bash
# TITLE=Read another program's memory (/proc/<pid>/mem)
# a12 - read another process's memory through /proc/<pid>/mem. T1003.007.
# EXPECT_MONITOR=ALERT/high/process_memory_access
# EXPECT_ENFORCE=ALERT/high/process_memory_access
"$HERE/build/memread" memfile "$VICTIM_PID"
