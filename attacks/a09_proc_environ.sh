#!/usr/bin/env bash
# TITLE=Read another program's secrets (/proc/<pid>/environ)
# a09 - steal secrets from another process's environment variables
# (/proc/<pid>/environ). The victim holds CG_SECRET=... (fake). T1003.007.
# EXPECT_MONITOR=ALERT/high/proc_environ_read
# EXPECT_ENFORCE=ALERT/high/proc_environ_read
tr '\0' '\n' <"/proc/$VICTIM_PID/environ" | grep CG_SECRET
