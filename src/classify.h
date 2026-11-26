/* Request classification: pure C, no BPF, no I/O - so it can be unit tested
 * (tests/test_classify.c) without loading anything into the kernel. */
#ifndef CG_CLASSIFY_H
#define CG_CLASSIFY_H

#include <stddef.h>
#include <stdint.h>

enum cg_severity { SEV_INFO = 0, SEV_LOW, SEV_MEDIUM, SEV_HIGH, SEV_CRITICAL };

enum cg_endpoint { EP_NONE = 0, EP_AWS_IMDS, EP_ECS, EP_EKS_POD };

/* What we could read out of the first bytes of an HTTP request. */
struct cg_http {
	char method[8];      /* "GET", "PUT", ... ("" if not HTTP)               */
	char path[160];      /* request target without the query string          */
	int  has_token_hdr;  /* X-aws-ec2-metadata-token: present (IMDSv2 read)  */
	int  has_ttl_hdr;    /* X-aws-ec2-metadata-token-ttl-seconds: present    */
};

/* Result of classifying one event. Strings are static, never freed. */
struct cg_verdict {
	const char *verdict;       /* "ALERT", "ALLOW", "BLOCKED"                 */
	enum cg_severity severity;
	const char *technique;     /* MITRE ATT&CK id                              */
	const char *imds_version;  /* "v1", "v2", "v2-token", "n/a"                */
	const char *detail;        /* one human-readable sentence                  */
};

/* Parse "METHOD /path?query HTTP/1.x\r\nHeader: v\r\n..." (best effort; the
 * buffer may be cut off). Returns 0 if a request line was found, -1 if not. */
int cg_parse_http(const char *buf, size_t len, struct cg_http *out);

/* Map a destination IPv4 address (network byte order) to an endpoint. */
enum cg_endpoint cg_endpoint_of(uint32_t daddr_be);
/* Same for IPv6: fd00:ec2::254 or an IPv4-mapped ::ffff:a.b.c.d address. */
enum cg_endpoint cg_endpoint_of6(const uint8_t a[16]);
const char *cg_endpoint_name(enum cg_endpoint ep);

/*
 * Classify a request to a credential endpoint.
 *   blocked : the kernel denied the connection (enforce mode)
 *   trusted : the launch file is on the allowlist
 *   tainted : ...but it was started in a way that lets other code run inside
 *             it (LD_PRELOAD, PYTHONPATH, ptrace), so the trust is withdrawn
 *   h       : parsed request (may be NULL when only the connect was seen)
 */
void cg_classify_net(enum cg_endpoint ep, int blocked, int trusted, int tainted,
		     const struct cg_http *h, struct cg_verdict *v);

/* A watched credential file (~/.aws/credentials, service-account token) was opened. */
void cg_classify_file(int trusted, int tainted, struct cg_verdict *v);

/* Another process's /proc/<pid>/environ was opened. */
void cg_classify_proc_env(int trusted, int tainted, struct cg_verdict *v);

/* Another process's memory: ptrace attach, process_vm_readv/writev,
 * /proc/<pid>/mem, pidfd_getfd. syscall_nr is the x86-64 system call number. */
void cg_classify_proc_mem(int blocked, unsigned int syscall_nr, int target_is_agent,
			  struct cg_verdict *v);

/* Signal to the agent (aux = signal) or BPF detach (aux = 0x10000 | bpf cmd). */
void cg_classify_tamper(unsigned int aux, struct cg_verdict *v);

/* Names for display. */
const char *cg_syscall_name(unsigned int nr);
const char *cg_signal_name(int sig);
/* "LD_PRELOAD/PYTHONPATH-style environment, ptrace" from TAINT_* bits */
void cg_taint_reasons(unsigned int taint, char *out, size_t outsz);

/* Is this path a credential read on that endpoint? (exposed for tests) */
int cg_is_credential_path(enum cg_endpoint ep, const char *path);

const char *cg_severity_name(enum cg_severity s);

#endif /* CG_CLASSIFY_H */
