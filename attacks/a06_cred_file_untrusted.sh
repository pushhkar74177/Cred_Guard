#!/usr/bin/env bash
# TITLE=Untrusted program reads an AWS credentials file
# a06 - untrusted process reads an AWS credentials file (T1552.001).
# Files are monitored, not blocked, in both modes.
# EXPECT_MONITOR=ALERT/critical/credential_file_open
# EXPECT_ENFORCE=ALERT/critical/credential_file_open
head -c 60 "$RUN/home/labuser/.aws/credentials"; echo
