#!/usr/bin/env bash
# TITLE=Read another program's memory (process_vm_readv)
# a11 - read another process's memory with process_vm_readv() (no attach).
# EXPECT_MONITOR=ALERT/high/process_memory_access
# EXPECT_ENFORCE=ALERT/high/process_memory_access
"$HERE/build/memread" vmread "$VICTIM_PID"
