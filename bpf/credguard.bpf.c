// SPDX-License-Identifier: GPL-2.0
/*
 * CredGuard eBPF programs (kernel side).
 *
 *  Process identity (who is this process, and is it trusted?)
 *    lsm.s/bprm_creds_for_exec - start of every execve(): remember the file the
 *                                caller named (for a script: the script itself)
 *                                - its absolute path and (dev, inode, generation)
 *    tp_btf/sched_process_exec - exec succeeded: commit the record, decide trust
 *                                (inode on the allowlist?) and taint (was it
 *                                started with LD_PRELOAD, PYTHONPATH, ...?)
 *    tp_btf/sched_process_fork - a forked child inherits the record
 *    tp_btf/sched_process_exit - drop the record when the process ends
 *
 *  Network (169.254.169.254, fd00:ec2::254, 169.254.170.2, 169.254.170.23)
 *    fentry/tcp_sendmsg        - MONITOR: copy the first bytes of every request
 *                                sent to a credential endpoint, with the sender
 *    lsm/socket_connect        - ENFORCE: deny connect() from untrusted processes
 *                                (IPv4, IPv6 and IPv4-mapped IPv6)
 *    cgroup/connect4           - fallback enforcement when BPF LSM is off
 *
 *  Files and other processes' secrets
 *    lsm/file_open             - watched credential files (by inode), and
 *                                /proc/<pid>/environ of another process
 *    lsm/ptrace_access_check   - ptrace attach, process_vm_readv/writev,
 *                                /proc/<pid>/mem, pidfd_getfd on another process
 *
 *  Tamper detection
 *    lsm/task_kill             - signals sent to the agent (kept in a pinned map)
 *    lsm/bpf                   - BPF link/program detach by another process
 *    syscall                   - cg_register_agent: tells the kernel the agent's PID
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>
#include "../src/credguard.h"

char LICENSE[] SEC("license") = "GPL";

#define AF_INET            2
#define AF_INET6           10
#define EPERM              1
#define PROC_SUPER_MAGIC   0x9fa0
#define PTRACE_MODE_ATTACH 0x02
#define SIGINT_            2
#define SIGKILL_           9
#define SIGTERM_           15
#define SIGSTOP_           19

#define RB_SIZE          (1 << 22)        /* 4 MB ring buffer (~6 000 events)        */
#define RB_WAKE_BACKLOG  (RB_SIZE / 8)    /* force a wake-up past 512 KB of backlog  */

/* PID namespace of the user-space daemon (set from the skeleton before load).
 * On WSL and inside containers the kernel's global PID differs from the PID the
 * daemon sees in /proc, so we translate into the daemon's namespace. */
const volatile __u64 pidns_dev = 0;
const volatile __u64 pidns_ino = 0;

/* Global TGID of the agent itself, set by cg_register_agent(). Its own file
 * opens and BPF calls are never reported. */
__u32 agent_tgid = 0;

/*
 * Pre-filter for lsm/file_open: bit (ino % 4096) is set for every watched
 * file. Written directly by the daemon through the memory-mapped .bss. With a
 * handful of watched files, more than 99.9 % of all opens in the system are
 * rejected by this single bit test and never pay for the hash lookup.
 */
#define WATCH_BLOOM_WORDS 64
__u64 watch_bloom[WATCH_BLOOM_WORDS] = {};

/* ------------------------------------------------------------------ maps -- */

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, RB_SIZE);
} events SEC(".maps");

/* index CFG_ENFORCE: 0 monitor, 1 enforce */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u32);
} cfg SEC(".maps");

/* Trusted launch files (config "allow_exec"), filled by the daemon. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, struct file_key);
	__type(value, __u8);
} trusted_files SEC(".maps");

/* Credential files to watch (config "watch_file"): key -> id for the daemon. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct file_key);
	__type(value, __u32);
} watched_files SEC(".maps");

/* per-CPU counters (enum cg_stat) */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, ST_MAX);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

/* Last tamper attempt; pinned at /sys/fs/bpf/cg_tamper_log so it outlives
 * the agent process (a kill -9 still leaves evidence). */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct tamper_rec);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} cg_tamper_log SEC(".maps");

/* What the kernel remembers about a process, recorded at exec time. */
struct proc_info {
	struct file_key launch; /* identity of the file passed to execve()          */
	char exe[PATH_LEN];     /* its absolute path                                */
	char interp[64];        /* "#!" interpreter if it is a script               */
	__u16 flags;            /* EVF_EXEC_KNOWN | EVF_SCRIPT | EVF_TRUSTED | EVF_TAINTED */
	__u16 taint;            /* TAINT_*                                          */
};

/* exec in progress: thread id -> record (between creds_for_exec and exec) */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, struct proc_info);
} pending SEC(".maps");

/* live processes: global tgid -> record */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);
	__type(value, struct proc_info);
} procs SEC(".maps");

/* Per-CPU scratch space: a proc_info is too big to build on the 512-byte BPF
 * stack. One slot per program so two programs never share a slot. */
#define SCRATCH_EXEC_START 0
#define SCRATCH_EXEC_DONE  1
#define SCRATCH_PTRACE     2
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 3);
	__type(key, __u32);
	__type(value, struct proc_info);
} scratch SEC(".maps");

/* buffer for one chunk of the environment while scanning it */
#define ENV_CHUNK     256
#define ENV_MAX_ITERS 4096   /* up to ~1 MB of environment, then fail closed */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, char[ENV_CHUNK]);
} envbuf SEC(".maps");

/* --------------------------------------------------------------- helpers -- */

static __always_inline struct proc_info *scratch_slot(__u32 slot)
{
	struct proc_info *pi = bpf_map_lookup_elem(&scratch, &slot);
	if (pi) {
		__builtin_memset(&pi->launch, 0, sizeof(pi->launch));
		pi->exe[0] = '\0';
		pi->interp[0] = '\0';
		pi->flags = 0;
		pi->taint = 0;
	}
	return pi;
}

static __always_inline void stat_inc(__u32 idx)
{
	__u64 *v = bpf_map_lookup_elem(&stats, &idx);
	if (v)
		*v += 1;
}

static __always_inline __u32 cur_tgid(void)
{
	if (pidns_dev && pidns_ino) {
		struct bpf_pidns_info ns = {};
		if (bpf_get_ns_current_pid_tgid(pidns_dev, pidns_ino, &ns, sizeof(ns)) == 0)
			return ns.tgid;
	}
	return bpf_get_current_pid_tgid() >> 32;
}

static __always_inline int is_agent(void)
{
	return agent_tgid && (bpf_get_current_pid_tgid() >> 32) == agent_tgid;
}

/* Is this IPv4 address (network byte order) one of the credential endpoints?
 * Three compares: this is the early exit for all ordinary traffic. */
static __always_inline int is_cred_endpoint(__u32 daddr)
{
	return daddr == bpf_htonl(IP_AWS_IMDS) || daddr == bpf_htonl(IP_ECS_CRED) ||
	       daddr == bpf_htonl(IP_EKS_POD);
}

/*
 * IPv6 destination: the IMDS IPv6 address, or an IPv4-mapped address
 * (::ffff:a.b.c.d) of a credential endpoint. Without the mapped case a dual-
 * stack socket could reach 169.254.169.254 while bypassing an IPv4-only check.
 */
static __always_inline int is_cred_endpoint6(const __u32 a[4])
{
	const __u8 imds6[16] = IP6_AWS_IMDS;
	const __u32 *w = (const __u32 *)imds6;
	if (a[0] == w[0] && a[1] == w[1] && a[2] == w[2] && a[3] == w[3])
		return 1;
	if (a[0] == 0 && a[1] == 0 && a[2] == bpf_htonl(0x0000ffff))
		return is_cred_endpoint(a[3]);
	return 0;
}

static __always_inline int enforce_on(void)
{
	__u32 k = CFG_ENFORCE, *v = bpf_map_lookup_elem(&cfg, &k);
	return v && *v;
}

/* Kernel identity of a file. gen = inode generation (changes on inode reuse). */
static __always_inline void key_of_inode(struct inode *inode, struct file_key *k, int with_gen)
{
	k->ino = BPF_CORE_READ(inode, i_ino);
	k->dev = BPF_CORE_READ(inode, i_sb, s_dev);
	k->gen = with_gen ? BPF_CORE_READ(inode, i_generation) : 0;
}

/* Is this file on the allowlist? Entries whose filesystem cannot report the
 * generation are stored with gen = GEN_ANY. */
static __always_inline int file_trusted(struct file_key *k)
{
	if (bpf_map_lookup_elem(&trusted_files, k))
		return 1;
	struct file_key any = { .ino = k->ino, .dev = k->dev, .gen = GEN_ANY };
	return bpf_map_lookup_elem(&trusted_files, &any) != NULL;
}

/* Does buf contain "credentials" in its first `scan` bytes? Used only on
 * metadata traffic, to decide whether to wake user space immediately. */
#define NEEDLE     "credentials"
#define NEEDLE_LEN 11
static __always_inline int has_credentials_word(const char *buf, int scan)
{
	const char needle[] = NEEDLE;
	for (int i = 0; i < 160 - NEEDLE_LEN; i++) {
		if (i >= scan - NEEDLE_LEN)
			break;
		int j;
		for (j = 0; j < NEEDLE_LEN; j++)
			if (buf[i + j] != needle[j])
				break;
		if (j == NEEDLE_LEN)
			return 1;
	}
	return 0;
}

/*
 * Submit with the right wake-up policy:
 *  - urgent events wake the daemon at once (BPF_RB_FORCE_WAKEUP)
 *  - other events are batched (BPF_RB_NO_WAKEUP); the daemon picks them up on
 *    its next poll timeout (<= 100 ms) - fewer wake-ups, less CPU
 *  - safety valve: if more than RB_WAKE_BACKLOG bytes are waiting, wake anyway
 *    so a burst of low-severity events can never fill the buffer silently
 */
static __always_inline void submit(struct event *e)
{
	__u64 flags = BPF_RB_NO_WAKEUP;
	if ((e->flags & EVF_URGENT) || bpf_ringbuf_query(&events, BPF_RB_AVAIL_DATA) > RB_WAKE_BACKLOG) {
		flags = BPF_RB_FORCE_WAKEUP;
		stat_inc(ST_WAKEUPS);
	}
	stat_inc(ST_EVENTS);
	bpf_ringbuf_submit(e, flags);
}

/* Reserve an event and fill the fields every event kind has. */
static __always_inline struct event *new_event(__u8 kind)
{
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		stat_inc(ST_DROPS);
		return NULL;
	}
	__builtin_memset(e, 0, __builtin_offsetof(struct event, comm));
	e->ts_ns = bpf_ktime_get_ns();
	e->uid = bpf_get_current_uid_gid();
	e->kind = kind;
	e->action = ACT_OBSERVE;
	bpf_get_current_comm(&e->comm, sizeof(e->comm));
	e->exe[0] = '\0';
	e->interp[0] = '\0';
	e->payload[0] = '\0';
	return e;
}

/* Copy a process record into the event. */
static __always_inline void fill_from_record(struct event *e, struct proc_info *pi)
{
	__builtin_memcpy(e->exe, pi->exe, sizeof(e->exe));
	__builtin_memcpy(e->interp, pi->interp, sizeof(e->interp));
	e->flags |= pi->flags;
	e->taint = pi->taint;
	e->exe_ino = pi->launch.ino;
	e->exe_dev = pi->launch.dev;
	e->exe_gen = pi->launch.gen;
}

/* Identity from the exec record only (usable from any program type). */
static __always_inline int add_identity_record(struct event *e)
{
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	struct proc_info *pi = bpf_map_lookup_elem(&procs, &tgid);
	if (!pi)
		return 0;
	fill_from_record(e, pi);
	return 1;
}

/*
 * Identity of the current process. Processes exec'd while the agent runs have
 * a record. Older ones are identified by the executable that is running now
 * (mm->exe_file): fine for compiled tools, but a script started before the
 * agent shows up as its interpreter and is not trusted.
 */
static __always_inline void add_identity(struct event *e)
{
	if (add_identity_record(e))
		return;
	struct task_struct *t = bpf_get_current_task_btf();
	struct file *f = BPF_CORE_READ(t, mm, exe_file);
	if (!f)
		return;
	struct file_key k;
	key_of_inode(BPF_CORE_READ(f, f_inode), &k, 1);
	e->exe_ino = k.ino;
	e->exe_dev = k.dev;
	e->exe_gen = k.gen;
	if (file_trusted(&k))
		e->flags |= EVF_TRUSTED;
}

/* trusted and not tainted: the only state allowed through in enforce mode */
static __always_inline int event_trusted(const struct event *e)
{
	return (e->flags & EVF_TRUSTED) && !(e->flags & EVF_TAINTED);
}

/* ---------------------------------------------------------- process table -- */

/* Start of execve(): bprm->file is the file the caller named - for a script
 * that is the script itself (e.g. /usr/bin/aws), not the interpreter. bpf_d_path
 * needs a sleepable LSM program, hence "lsm.s". Never denies anything. */
SEC("lsm.s/bprm_creds_for_exec")
int BPF_PROG(cg_exec_start, struct linux_binprm *bprm)
{
	struct proc_info *pi = scratch_slot(SCRATCH_EXEC_START);
	__u32 tid = (__u32)bpf_get_current_pid_tgid();

	if (!pi)
		return 0;
	key_of_inode(bprm->file->f_inode, &pi->launch, 1);
	/* cast away const: on some kernels bpf_d_path()'s prototype takes a
	 * non-const struct path * (it only reads it). Harmless, silences a
	 * -Wincompatible-pointer-types-discards-qualifiers warning on EC2 kernels. */
	if (bpf_d_path((struct path *)&bprm->file->f_path, pi->exe, sizeof(pi->exe)) < 0)
		pi->exe[0] = '\0';
	pi->flags = EVF_EXEC_KNOWN;
	bpf_map_update_elem(&pending, &tid, pi, BPF_ANY);
	return 0;
}

/*
 * Environment variables that make a trusted program run someone else's code:
 * the dynamic loader's preload hooks, Python's module search paths and start-up
 * hooks, Node's options. A trusted launch file started with any of these is
 * marked TAINTED and loses its trust.
 *
 * LD_LIBRARY_PATH is deliberately NOT here. It only changes the library search
 * order (injection needs a library the binary actually links against, a much
 * higher bar than LD_PRELOAD), and it is set legitimately by self-contained
 * tools - the AWS CLI v2 is a PyInstaller bundle that sets LD_LIBRARY_PATH to
 * its own lib directory on start-up, so treating it as injection blocked the
 * real AWS CLI in enforce mode on EC2 (Week 4 finding). LD_PRELOAD and LD_AUDIT,
 * which load arbitrary shared objects, are kept.
 */
#define N_TAINT_VARS  8
#define TAINT_VAR_LEN 20
const char taint_vars[N_TAINT_VARS][TAINT_VAR_LEN] = {
	"LD_PRELOAD=", "LD_AUDIT=", "PYTHONPATH=", "PYTHONHOME=",
	"PYTHONUSERBASE=", "PYTHONINSPECT=", "PYTHONSTARTUP=", "NODE_OPTIONS=",
};

static __always_inline int env_is_dangerous(const char *s)
{
	for (int v = 0; v < N_TAINT_VARS; v++) {
		int i;
		for (i = 0; i < TAINT_VAR_LEN; i++) {
			char c = taint_vars[v][i];
			if (c == '\0')
				return 1;          /* whole prefix matched */
			if (s[i] != c)
				break;
		}
	}
	return 0;
}

struct env_scan {
	__u64 ptr, end;   /* user addresses of the environment block */
	__u32 cont;       /* 1 while skipping the rest of a long string */
	__u32 taint;
};

/* bpf_loop callback: examine one environment string (or 255-byte chunk). */
static long env_scan_step(__u64 idx, void *data)
{
	struct env_scan *c = data;
	__u32 k = 0;
	char *buf = bpf_map_lookup_elem(&envbuf, &k);

	if (!buf || c->ptr >= c->end)
		return 1;
	long n = bpf_probe_read_user_str(buf, ENV_CHUNK, (const void *)c->ptr);
	if (n <= 0) {
		c->taint |= TAINT_ENV_SCAN;
		return 1;
	}
	if (!c->cont && env_is_dangerous(buf))
		c->taint |= TAINT_ENV;
	if (n == ENV_CHUNK) {            /* no NUL yet: string continues */
		c->ptr += ENV_CHUNK - 1;
		c->cont = 1;
	} else {
		c->ptr += n;
		c->cont = 0;
	}
	return 0;
}

/* exec succeeded: commit the pending record to the process table. */
SEC("tp_btf/sched_process_exec")
int BPF_PROG(cg_exec_done, struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm)
{
	__u32 tid = old_pid, tgid = p->tgid;
	struct proc_info *pi = bpf_map_lookup_elem(&pending, &tid);
	struct proc_info *rec = scratch_slot(SCRATCH_EXEC_DONE);

	if (!rec)
		return 0;
	if (pi) {
		__builtin_memcpy(rec, pi, sizeof(*rec));
		bpf_map_delete_elem(&pending, &tid);
	} else {
		/* BPF LSM unavailable: identify the final executable instead */
		key_of_inode(bprm->file->f_inode, &rec->launch, 1);
		bpf_probe_read_kernel_str(rec->exe, sizeof(rec->exe), bprm->filename);
		rec->flags = EVF_EXEC_KNOWN;
	}
	/* For "#!" scripts the kernel replaced bprm->interp with the interpreter. */
	if (bprm->interp != bprm->filename) {
		bpf_probe_read_kernel_str(rec->interp, sizeof(rec->interp), bprm->interp);
		rec->flags |= EVF_SCRIPT;
	}

	if (file_trusted(&rec->launch)) {
		rec->flags |= EVF_TRUSTED;
		/* Only trusted programs are worth scanning: an untrusted one gets
		 * nothing from a clean environment anyway. */
		struct env_scan c = {
			.ptr = BPF_CORE_READ(p, mm, env_start),
			.end = BPF_CORE_READ(p, mm, env_end),
		};
		bpf_loop(ENV_MAX_ITERS, env_scan_step, &c, 0);
		if (c.ptr < c.end)
			c.taint |= TAINT_ENV_SCAN;  /* ran out of iterations: fail closed */
		if (c.taint) {
			rec->taint |= c.taint;
			rec->flags |= EVF_TAINTED;
		}
	}
	bpf_map_update_elem(&procs, &tgid, rec, BPF_ANY);
	return 0;
}

/* fork without exec: the child runs the same program, so it inherits the record */
SEC("tp_btf/sched_process_fork")
int BPF_PROG(cg_fork, struct task_struct *parent, struct task_struct *child)
{
	__u32 ptgid = parent->tgid, ctgid = child->tgid;
	if (ptgid == ctgid)
		return 0; /* new thread, same process */
	struct proc_info *pi = bpf_map_lookup_elem(&procs, &ptgid);
	if (pi)
		bpf_map_update_elem(&procs, &ctgid, pi, BPF_ANY);
	return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(cg_exit, struct task_struct *p)
{
	__u32 tgid = p->tgid;
	if (p->pid == p->tgid) /* thread-group leader: the process is ending */
		bpf_map_delete_elem(&procs, &tgid);
	return 0;
}

/* -------------------------------------------------------------- network -- */

/* fentry: BPF trampoline instead of a kprobe breakpoint - cheaper per call, and
 * kernel structs can be read directly (no bpf_probe_read for every field). */
SEC("fentry/tcp_sendmsg")
int BPF_PROG(cg_tcp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size)
{
	__u32 daddr = sk->__sk_common.skc_daddr;
	__u16 is6 = 0;

	if (!is_cred_endpoint(daddr)) {
		if (sk->__sk_common.skc_family != AF_INET6)
			return 0;                  /* ordinary IPv4 traffic: leave at once */
		__u32 a6[4];
		__builtin_memcpy(a6, &sk->__sk_common.skc_v6_daddr, sizeof(a6));
		if (!is_cred_endpoint6(a6))
			return 0;
		is6 = 1;
	}

	/* Only the outbound request to the service (port 80). This skips the
	 * service's own response packets, whose socket carries an ephemeral port. */
	__u16 dport = bpf_ntohs(sk->__sk_common.skc_dport);
	if (dport != 80)
		return 0;

	struct event *e = new_event(EV_NET_SEND);
	if (!e)
		return 0;

	struct task_struct *t = bpf_get_current_task_btf();
	e->pid = cur_tgid();
	e->start_ns = t->group_leader->start_time;
	e->daddr = daddr;
	e->dport = dport;
	if (is6) {
		__builtin_memcpy(e->daddr6, &sk->__sk_common.skc_v6_daddr, sizeof(e->daddr6));
		e->flags |= EVF_IPV6;
	}
	add_identity(e);

	/* Pull the first bytes of the request out of the msghdr iterator.
	 * The numeric value of ITER_UBUF differs between kernel versions (5 on
	 * 6.6, 0 on 6.18), so resolve it with a CO-RE enum relocation. */
	const void *base;
	if (msg->msg_iter.iter_type == bpf_core_enum_value(enum iter_type, ITER_UBUF))
		base = msg->msg_iter.ubuf;
	else
		base = msg->msg_iter.__iov->iov_base;

	if (base) {
		__u32 n = size < PAYLOAD_LEN - 1 ? size : PAYLOAD_LEN - 1;
		if (bpf_probe_read_user(e->payload, n & (PAYLOAD_LEN - 1), base) == 0) {
			e->payload_len = n;
			e->payload[n & (PAYLOAD_LEN - 1)] = '\0';
		}
	}

	/* container credential endpoints serve nothing but credentials */
	if ((!is6 && daddr != bpf_htonl(IP_AWS_IMDS)) ||
	    has_credentials_word(e->payload, e->payload_len))
		e->flags |= EVF_URGENT;

	submit(e);
	return 0;
}

/*
 * Enforcement: runs inside connect(), before any packet is sent. Trust is the
 * kernel's own decision from the exec record (launch file inode on the
 * allowlist, not tainted) - the process name plays no part.
 */
SEC("lsm/socket_connect")
int BPF_PROG(cg_sock_connect, struct socket *sock, struct sockaddr *address, int addrlen, int ret)
{
	__u32 daddr = 0, a6[4] = {};
	__u16 port, fam, is6 = 0;

	if (ret)
		return ret;                       /* an earlier LSM already denied it */
	fam = address->sa_family;
	if (fam == AF_INET) {
		if (addrlen < (int)sizeof(struct sockaddr_in))
			return 0;
		struct sockaddr_in *sin = (struct sockaddr_in *)address;
		daddr = BPF_CORE_READ(sin, sin_addr.s_addr);
		if (!is_cred_endpoint(daddr))
			return 0;
		port = BPF_CORE_READ(sin, sin_port);
	} else if (fam == AF_INET6) {
		if (addrlen < (int)sizeof(struct sockaddr_in6))
			return 0;
		struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)address;
		BPF_CORE_READ_INTO(&a6, sin6, sin6_addr.in6_u.u6_addr32);
		if (!is_cred_endpoint6(a6))
			return 0;
		port = BPF_CORE_READ(sin6, sin6_port);
		is6 = 1;
	} else {
		return 0;
	}

	if (!enforce_on())
		return 0;                         /* monitor: tcp_sendmsg reports it */

	struct event *e = new_event(EV_NET_CONNECT);
	if (!e)
		return -EPERM;                    /* fail closed in enforce mode */
	e->pid = cur_tgid();
	e->daddr = daddr;
	e->dport = bpf_ntohs(port);
	if (is6) {
		__builtin_memcpy(e->daddr6, a6, sizeof(e->daddr6));
		e->flags |= EVF_IPV6;
	}
	add_identity(e);
	if (event_trusted(e)) {
		bpf_ringbuf_discard(e, BPF_RB_NO_WAKEUP);
		return 0;                         /* trusted: allowed, send hook logs ALLOW */
	}
	e->action = ACT_BLOCKED;
	e->flags |= EVF_URGENT;
	submit(e);
	return -EPERM;
}

/* Fallback enforcement for kernels without BPF LSM (IPv4 only, exec-record
 * trust only). Loaded only when lsm/socket_connect cannot be. */
SEC("cgroup/connect4")
int cg_connect4(struct bpf_sock_addr *ctx)
{
	if (!is_cred_endpoint(ctx->user_ip4))
		return 1;
	if (!enforce_on())
		return 1;
	struct event *e = new_event(EV_NET_CONNECT);
	if (!e)
		return 0;
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->daddr = ctx->user_ip4;
	e->dport = bpf_ntohs(ctx->user_port);
	add_identity_record(e);
	if (event_trusted(e)) {
		bpf_ringbuf_discard(e, BPF_RB_NO_WAKEUP);
		return 1;
	}
	e->action = ACT_BLOCKED;
	e->flags |= EVF_URGENT;
	submit(e);
	return 0; /* deny */
}

/* ---------------------------------------------------- files and /proc ---- */

/* Parse a decimal PID from a dentry name ("1234"). 0 if not a number. */
static __always_inline __u32 dentry_pid(struct dentry *d)
{
	char name[12] = {};
	__u32 v = 0;
	bpf_probe_read_kernel_str(name, sizeof(name), BPF_CORE_READ(d, d_name.name));
	for (int i = 0; i < 11; i++) {
		char c = name[i];
		if (c == '\0')
			return i ? v : 0;
		if (c < '0' || c > '9')
			return 0;
		v = v * 10 + (c - '0');
	}
	return 0;
}

static __always_inline int dentry_name_is(struct dentry *d, const char *want, int len)
{
	char name[8] = {};
	if (BPF_CORE_READ(d, d_name.len) != len)
		return 0;
	bpf_probe_read_kernel(name, sizeof(name), BPF_CORE_READ(d, d_name.name));
	for (int i = 0; i < 8; i++) {
		if (i >= len)
			break;
		if (name[i] != want[i])
			return 0;
	}
	return 1;
}

/*
 * Runs on every open() in the system, so the common path must be cheap:
 * one hash lookup by inode, then a superblock-magic compare.
 */
SEC("lsm/file_open")
int BPF_PROG(cg_file_open, struct file *file, int ret)
{
	if (ret)
		return ret;
	struct inode *inode = file->f_inode;
	__u64 ino = inode->i_ino;
	__u32 *wid = NULL;
	struct file_key k = {};

	if (watch_bloom[(ino >> 6) & (WATCH_BLOOM_WORDS - 1)] & (1ULL << (ino & 63))) {
		k.ino = ino;
		k.dev = inode->i_sb->s_dev;
		wid = bpf_map_lookup_elem(&watched_files, &k);
	}
	if (wid) {
		if (is_agent())
			return 0;
		struct event *e = new_event(EV_FILE_OPEN);
		if (!e)
			return 0;
		e->pid = cur_tgid();
		e->file_ino = k.ino;
		e->file_dev = k.dev;
		e->aux = *wid;
		add_identity(e);
		if (!event_trusted(e))
			e->flags |= EVF_URGENT;
		submit(e);
		return 0;
	}

	if (inode->i_sb->s_magic != PROC_SUPER_MAGIC)
		return 0;

	/* /proc/<pid>/environ or /proc/<pid>/task/<tid>/environ */
	struct dentry *d = file->f_path.dentry;
	if (!dentry_name_is(d, "environ", 7))
		return 0;
	struct dentry *parent = BPF_CORE_READ(d, d_parent);
	struct dentry *gp = BPF_CORE_READ(parent, d_parent);
	__u32 target = dentry_name_is(gp, "task", 4) ? dentry_pid(BPF_CORE_READ(gp, d_parent))
						     : dentry_pid(parent);
	if (!target || target == cur_tgid() || is_agent())
		return 0;                          /* own environment: fine */

	struct event *e = new_event(EV_PROC_ENV);
	if (!e)
		return 0;
	e->pid = cur_tgid();
	e->target_pid = target;
	add_identity(e);
	e->flags |= EVF_URGENT;
	submit(e);
	return 0;
}

/* Withdraw trust from a process whose memory another process can now touch. */
static __always_inline void taint_task(struct task_struct *child)
{
	__u32 tgid = BPF_CORE_READ(child, tgid);
	struct proc_info *pi = bpf_map_lookup_elem(&procs, &tgid);
	if (pi) {
		if (pi->flags & EVF_TRUSTED) {
			pi->flags |= EVF_TAINTED;
			pi->taint |= TAINT_PTRACE;
		}
		return;
	}
	/* started before the agent: create a record from its running executable */
	struct file *f = BPF_CORE_READ(child, mm, exe_file);
	struct proc_info *rec = scratch_slot(SCRATCH_PTRACE);
	if (!f || !rec)
		return;
	key_of_inode(BPF_CORE_READ(f, f_inode), &rec->launch, 1);
	if (!file_trusted(&rec->launch))
		return;
	rec->flags = EVF_TRUSTED | EVF_TAINTED;
	rec->taint = TAINT_PTRACE;
	bpf_map_update_elem(&procs, &tgid, rec, BPF_ANY);
}

/*
 * PTRACE_MODE_ATTACH checks come from ptrace attach/seize, process_vm_readv/
 * writev, opening /proc/<pid>/mem and pidfd_getfd - all ways to read or change
 * another process's memory. (Read-only checks for ps/top are ignored.)
 * Same-process access never reaches this hook.
 */
SEC("lsm/ptrace_access_check")
int BPF_PROG(cg_ptrace_check, struct task_struct *child, unsigned int mode, int ret)
{
	if (ret)
		return ret;
	if (!(mode & PTRACE_MODE_ATTACH) || is_agent())
		return 0;

	__u32 target = child->tgid;
	taint_task(child);

	struct event *e = new_event(EV_PROC_MEM);
	if (!e)
		return 0;
	e->pid = cur_tgid();
	e->target_pid = target;
#ifdef __TARGET_ARCH_x86
	struct pt_regs *regs = (struct pt_regs *)bpf_task_pt_regs(bpf_get_current_task_btf());
	e->aux = regs->orig_ax;               /* which system call asked */
#endif
	add_identity(e);
	e->flags |= EVF_URGENT;
	/* self-protection: in enforce mode nobody may attach to the agent */
	if (target == agent_tgid && enforce_on()) {
		e->action = ACT_BLOCKED;
		submit(e);
		return -EPERM;
	}
	submit(e);
	return 0;
}

/* ------------------------------------------------------------- tamper ---- */

SEC("lsm/task_kill")
int BPF_PROG(cg_task_kill, struct task_struct *p, struct kernel_siginfo *info, int sig,
	     const struct cred *cred, int ret)
{
	if (ret)
		return ret;
	if (!agent_tgid || p->tgid != agent_tgid || is_agent())
		return 0;
	/* 0 = "does it exist?" probe; CHLD/CONT/URG/WINCH are ignored by default
	 * and cannot stop the agent */
	if (sig == 0 || sig == 17 || sig == 18 || sig == 23 || sig == 28)
		return 0;

	/* durable record first: after SIGKILL the agent cannot read its ring buffer */
	__u32 k = 0;
	struct tamper_rec *r = bpf_map_lookup_elem(&cg_tamper_log, &k);
	if (r) {
		r->count += 1;
		r->boot_ns = bpf_ktime_get_boot_ns();
		r->sender_pid = bpf_get_current_pid_tgid() >> 32;
		r->sig = sig;
		bpf_get_current_comm(r->comm, sizeof(r->comm));
		__u32 tgid = r->sender_pid;
		struct proc_info *pi = bpf_map_lookup_elem(&procs, &tgid);
		if (pi)
			__builtin_memcpy(r->exe, pi->exe, sizeof(r->exe));
		else
			r->exe[0] = '\0';
	}

	struct event *e = new_event(EV_TAMPER);
	if (!e)
		return 0;
	e->pid = cur_tgid();
	e->target_pid = agent_tgid;
	e->aux = sig;
	add_identity(e);
	e->flags |= EVF_URGENT;
	submit(e);
	return 0;
}

SEC("lsm/bpf")
int BPF_PROG(cg_bpf_cmd, int cmd, union bpf_attr *attr, unsigned int size, bool kernel, int ret)
{
	if (ret)
		return ret;
	if ((cmd != BPF_LINK_DETACH && cmd != BPF_PROG_DETACH) || !agent_tgid || is_agent())
		return 0;
	struct event *e = new_event(EV_TAMPER);
	if (!e)
		return 0;
	e->pid = cur_tgid();
	e->target_pid = agent_tgid;
	e->aux = 0x10000 | cmd;                  /* 0x10000 marks "bpf command", not a signal */
	add_identity(e);
	e->flags |= EVF_URGENT;
	submit(e);
	return 0;
}

/* Run once by the daemon (BPF_PROG_RUN) right after loading: records the
 * agent's own TGID as the kernel sees it, so the agent is never reported. */
SEC("syscall")
int cg_register_agent(void *ctx)
{
	agent_tgid = bpf_get_current_pid_tgid() >> 32;
	return 0;
}
