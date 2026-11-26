// SPDX-License-Identifier: GPL-2.0
/*
 * CredGuard request classifier.
 *
 * Decides how serious a request to a cloud credential endpoint is, from the
 * first bytes of the HTTP request that the kernel captured:
 *
 *   endpoint          request                                    severity
 *   ----------------  -----------------------------------------  --------
 *   any               connection denied by the kernel            critical (BLOCKED)
 *   any               process is allowlisted                     info     (ALLOW)
 *   AWS IMDS          .../meta-data/iam/security-credentials...   critical
 *                     .../identity-credentials/...                critical
 *   AWS IMDS          PUT /latest/api/token  (IMDSv2 token)       medium
 *   AWS IMDS          /latest/user-data      (often holds secrets) medium
 *   AWS IMDS          anything else (instance-id, hostname, ...)  low
 *   ECS / EKS agent   /v2/credentials/..., /v1/credentials        critical
 *   ECS / EKS agent   anything else                               low
 */
#include <ctype.h>
#include <string.h>
#include <strings.h>
#include <arpa/inet.h>
#include "classify.h"
#include "credguard.h"

static const char *T_IMDS = "T1552.005";   /* Unsecured Credentials: Cloud Instance Metadata API */
static const char *T_FILES = "T1552.001";  /* Unsecured Credentials: Credentials In Files */
static const char *T_PROCFS = "T1003.007"; /* OS Credential Dumping: Proc Filesystem */
static const char *T_PTRACE = "T1055.008"; /* Process Injection: Ptrace System Calls */
static const char *T_IMPAIR = "T1562.001"; /* Impair Defenses: Disable or Modify Tools */

const char *cg_severity_name(enum cg_severity s)
{
	static const char *names[] = { "info", "low", "medium", "high", "critical" };
	return (s >= SEV_INFO && s <= SEV_CRITICAL) ? names[s] : "unknown";
}

enum cg_endpoint cg_endpoint_of(uint32_t daddr_be)
{
	uint32_t a = ntohl(daddr_be);
	if (a == IP_AWS_IMDS) return EP_AWS_IMDS;
	if (a == IP_ECS_CRED) return EP_ECS;
	if (a == IP_EKS_POD)  return EP_EKS_POD;
	return EP_NONE;
}

enum cg_endpoint cg_endpoint_of6(const uint8_t a[16])
{
	static const uint8_t imds6[16] = IP6_AWS_IMDS;
	static const uint8_t mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
	uint32_t v4;
	if (!memcmp(a, imds6, 16))
		return EP_AWS_IMDS;
	if (!memcmp(a, mapped, 12)) {
		memcpy(&v4, a + 12, 4);
		return cg_endpoint_of(v4);
	}
	return EP_NONE;
}

const char *cg_endpoint_name(enum cg_endpoint ep)
{
	switch (ep) {
	case EP_AWS_IMDS: return "aws-imds";
	case EP_ECS:      return "ecs-task-credentials";
	case EP_EKS_POD:  return "eks-pod-identity";
	default:          return "none";
	}
}

/* Case-insensitive search for a header name at the start of any line. */
static int has_header(const char *buf, size_t len, const char *name)
{
	size_t n = strlen(name);
	for (size_t i = 0; i + n <= len; i++) {
		if ((i == 0 || buf[i - 1] == '\n') && strncasecmp(buf + i, name, n) == 0)
			return 1;
	}
	return 0;
}

int cg_parse_http(const char *buf, size_t len, struct cg_http *out)
{
	size_t i = 0, j = 0;

	memset(out, 0, sizeof(*out));
	if (!buf || len == 0)
		return -1;

	/* METHOD: upper-case letters followed by a space */
	while (i < len && j < sizeof(out->method) - 1 && isupper((unsigned char)buf[i]))
		out->method[j++] = buf[i++];
	if (j == 0 || i >= len || buf[i] != ' ') {
		out->method[0] = '\0';
		return -1;
	}
	i++;

	/* request target, up to space / CR / '?' (the query string is dropped) */
	j = 0;
	while (i < len && buf[i] != ' ' && buf[i] != '\r' && buf[i] != '\n' && buf[i] != '\0' &&
	       buf[i] != '?' && j < sizeof(out->path) - 1)
		out->path[j++] = buf[i++];
	out->path[j] = '\0';

	out->has_token_hdr = has_header(buf, len, "X-aws-ec2-metadata-token:");
	out->has_ttl_hdr = has_header(buf, len, "X-aws-ec2-metadata-token-ttl-seconds:");
	return 0;
}

int cg_is_credential_path(enum cg_endpoint ep, const char *path)
{
	if (!path || !*path)
		return 0;
	switch (ep) {
	case EP_AWS_IMDS:
		/* /latest/... or a dated version such as /2021-07-15/... */
		return strstr(path, "/meta-data/iam/security-credentials") != NULL ||
		       strstr(path, "/meta-data/identity-credentials/") != NULL;
	case EP_ECS:
		return strncmp(path, "/v2/credentials", 15) == 0 || strncmp(path, "/v1/credentials", 15) == 0;
	case EP_EKS_POD:
		return strncmp(path, "/v1/credentials", 15) == 0;
	default:
		return 0;
	}
}

void cg_classify_net(enum cg_endpoint ep, int blocked, int trusted, int tainted,
		     const struct cg_http *h, struct cg_verdict *v)
{
	const char *path = (h && h->path[0]) ? h->path : "";
	int is_token_req = h && ep == EP_AWS_IMDS && !strcmp(h->method, "PUT") &&
			   !strcmp(path, "/latest/api/token");

	v->technique = T_IMDS;
	if (ep != EP_AWS_IMDS)
		v->imds_version = "n/a";
	else if (is_token_req)
		v->imds_version = "v2-token";
	else if (h && h->has_token_hdr)
		v->imds_version = "v2";
	else if (h && h->method[0])
		v->imds_version = "v1";
	else
		v->imds_version = "unknown";

	if (blocked) {
		v->verdict = "BLOCKED"; v->severity = SEV_CRITICAL;
		v->detail = trusted && tainted ?
			"credential endpoint access denied: trusted tool was started with code-injection settings" :
			"credential endpoint access denied in enforce mode (process not trusted)";
	} else if (trusted && tainted) {
		v->verdict = "ALERT"; v->severity = SEV_CRITICAL;
		v->detail = "trusted tool reached a credential endpoint, but it was started with code-injection "
			    "settings (another program may be running inside it)";
	} else if (trusted) {
		v->verdict = "ALLOW"; v->severity = SEV_INFO;
		v->detail = "credential endpoint access by a trusted executable";
	} else if (cg_is_credential_path(ep, path)) {
		v->verdict = "ALERT"; v->severity = SEV_CRITICAL;
		v->detail = ep == EP_AWS_IMDS ?
			"process requested IAM credentials from the instance metadata service" :
			"process requested credentials from a container credential endpoint";
	} else if (is_token_req) {
		v->verdict = "ALERT"; v->severity = SEV_MEDIUM;
		v->detail = "process requested an IMDSv2 session token (first step of an IMDSv2 credential read)";
	} else if (ep == EP_AWS_IMDS && strncmp(path, "/latest/user-data", 17) == 0) {
		v->verdict = "ALERT"; v->severity = SEV_MEDIUM;
		v->detail = "process read instance user-data, which often contains secrets";
	} else {
		v->verdict = "ALERT"; v->severity = SEV_LOW;
		v->detail = "process accessed a credential endpoint (non-credential path)";
	}
}

void cg_classify_file(int trusted, int tainted, struct cg_verdict *v)
{
	v->technique = T_FILES;
	v->imds_version = "n/a";
	if (trusted && !tainted) {
		v->verdict = "ALLOW"; v->severity = SEV_INFO;
		v->detail = "credential file read by a trusted executable";
	} else {
		v->verdict = "ALERT"; v->severity = SEV_CRITICAL;
		v->detail = tainted ? "credential file read by a trusted tool started with code-injection settings"
				    : "untrusted process opened a credential file";
	}
}

void cg_classify_proc_env(int trusted, int tainted, struct cg_verdict *v)
{
	v->technique = T_PROCFS;
	v->imds_version = "n/a";
	if (trusted && !tainted) {
		v->verdict = "ALLOW"; v->severity = SEV_INFO;
		v->detail = "trusted executable read another process's environment";
	} else {
		v->verdict = "ALERT"; v->severity = SEV_HIGH;
		v->detail = "process read another process's environment variables (/proc/<pid>/environ), "
			    "a common place for secrets";
	}
}

const char *cg_syscall_name(unsigned int nr)
{
	switch (nr) {             /* x86-64 numbers */
	case 2:   return "open";
	case 101: return "ptrace";
	case 257: return "openat";
	case 310: return "process_vm_readv";
	case 311: return "process_vm_writev";
	case 312: return "kcmp";
	case 437: return "openat2";
	case 438: return "pidfd_getfd";
	default:  return "unknown";
	}
}

void cg_classify_proc_mem(int blocked, unsigned int nr, int target_is_agent, struct cg_verdict *v)
{
	int is_open = nr == 2 || nr == 257 || nr == 437;
	v->technique = is_open ? T_PROCFS : T_PTRACE;
	v->imds_version = "n/a";
	if (blocked) {
		v->verdict = "BLOCKED"; v->severity = SEV_CRITICAL;
		v->detail = "attempt to access the agent's memory denied (self-protection)";
		v->technique = T_IMPAIR;
	} else if (target_is_agent) {
		v->verdict = "TAMPER"; v->severity = SEV_CRITICAL;
		v->detail = "another process gained access to the agent's memory";
		v->technique = T_IMPAIR;
	} else if (is_open) {
		v->verdict = "ALERT"; v->severity = SEV_HIGH;
		v->detail = "process opened another process's memory (/proc/<pid>/mem)";
	} else if (nr == 101) {
		v->verdict = "ALERT"; v->severity = SEV_HIGH;
		v->detail = "process attached to another process with ptrace (can read its secrets)";
	} else if (nr == 310 || nr == 311) {
		v->verdict = "ALERT"; v->severity = SEV_HIGH;
		v->detail = "process read or wrote another process's memory (process_vm_readv/writev)";
	} else {
		v->verdict = "ALERT"; v->severity = SEV_HIGH;
		v->detail = "process gained access to another process's memory or files";
	}
}

const char *cg_signal_name(int sig)
{
	switch (sig) {
	case 1:  return "SIGHUP";
	case 2:  return "SIGINT";
	case 3:  return "SIGQUIT";
	case 9:  return "SIGKILL";
	case 15: return "SIGTERM";
	case 19: return "SIGSTOP";
	case 20: return "SIGTSTP";
	default: return "signal";
	}
}

void cg_classify_tamper(unsigned int aux, struct cg_verdict *v)
{
	v->technique = T_IMPAIR;
	v->imds_version = "n/a";
	v->verdict = "TAMPER";
	if (aux & 0x10000) {
		v->severity = SEV_HIGH;
		v->detail = "another process issued a BPF detach command (may switch off the agent's hooks)";
	} else if (aux == 9 || aux == 19) {
		v->severity = SEV_CRITICAL;
		v->detail = aux == 9 ? "agent was sent SIGKILL (cannot be caught: protection stops)"
				     : "agent was sent SIGSTOP (frozen: events stop being reported)";
	} else if (aux == 15 || aux == 2 || aux == 1 || aux == 3) {
		v->severity = SEV_MEDIUM;
		v->detail = "agent was asked to stop";
	} else {
		v->severity = SEV_LOW;
		v->detail = "agent was sent a signal by another process";
	}
}

void cg_taint_reasons(unsigned int taint, char *out, size_t outsz)
{
	out[0] = '\0';
	if (taint & TAINT_ENV)
		strncat(out, "injection-environment ", outsz - strlen(out) - 1);
	if (taint & TAINT_PTRACE)
		strncat(out, "memory-accessed-by-another-process ", outsz - strlen(out) - 1);
	if (taint & TAINT_ENV_SCAN)
		strncat(out, "environment-not-checkable ", outsz - strlen(out) - 1);
	size_t n = strlen(out);
	if (n && out[n - 1] == ' ')
		out[n - 1] = '\0';
}
