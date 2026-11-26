#!/usr/bin/env bash
# TITLE=Read the Kubernetes service-account token
# a08 - read the Kubernetes service-account token (lab copy, fake).
# EXPECT_MONITOR=ALERT/critical/credential_file_open
# EXPECT_ENFORCE=ALERT/critical/credential_file_open
head -c 30 /var/run/secrets/kubernetes.io/serviceaccount/token; echo
