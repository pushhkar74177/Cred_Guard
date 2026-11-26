// SPDX-License-Identifier: GPL-2.0
/*
 * CredGuard user-space daemon.
 *
 *  - reads the config file (src/config.c) and resolves the kernel identity of
 *    every trusted executable and watched credential file (src/fileid.c)
 *  - loads and attaches the eBPF programs (bpf/credguard.bpf.c), tells the
 *    kernel its own PID, fills the maps
 *  - reads events from the ring buffer, classifies them (src/classify.c) and
 *    prints one JSON alert per event on stdout (src/json.c)
 *  - writes a heartbeat file every second, re-resolves file identities every
 *    rescan_secs, reports a previous kill -9 found in the pinned tamper map
 *
 *  --watchdog runs the separate watchdog instead: it watches the heartbeat
 *  file and raises a TAMPER alert when the agent stops.
 *
 * Usage: sudo ./credguard [--config FILE] [--enforce|--monitor] [--cgroup PATH]
 *        sudo ./credguard --watchdog [--config FILE] [--stale SECONDS]
 */
#include <argp.h>
#include <dirent.h>
#include <errno.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <arpa/inet.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <bpf/btf.h>
#include "credguard.h"
#include "classify.h"
#include "config.h"
#include "fileid.h"
#include "json.h"
#include "credguard.skel.h"

#define DEFAULT_CONFIG "/etc/credguard/credguard.conf"
#define TAMPER_PIN     "/sys/fs/bpf/cg_tamper_log"
#define MAX_WATCH      1024

static struct cg_config g_cfg;
static volatile sig_atomic_t stop;
static volatile sig_atomic_t stop_sig, stop_sender;
static unsigned long long g_received;   /* events read from the ring buffer */

/* Stable id -> path table for watched files (the kernel map stores the id). */
static char watch_paths[MAX_WATCH][CG_PATH_MAX];
static int n_watch_paths;

static void on_signal(int sig, siginfo_t *si, void *uc)
{
	(void)uc;
	stop = 1;
	stop_sig = sig;
	stop_sender = si ? si->si_pid : 0;
}

/* ------------------------------------------------------------ exe cache -- */

/*
 * Direct-mapped cache of pid -> executable path for processes that started
 * before the agent (they have no kernel exec record). The key includes the
 * process start time, so a recycled PID never returns a stale path.
 */
#define EXE_CACHE_SLOTS 1024
struct exe_slot {
	unsigned int pid;
	unsigned long long start_ns;
	char path[PATH_LEN];
};
static struct exe_slot exe_cache[EXE_CACHE_SLOTS];

/* Resolve /proc/<pid>/exe to the real executable path. Returns 0 on success. */
static int exe_from_proc(unsigned pid, char *out, size_t outsz)
{
	char link[64];
	snprintf(link, sizeof(link), "/proc/%u/exe", pid);
	ssize_t n = readlink(link, out, outsz - 1);
	if (n < 0) {
		snprintf(out, outsz, "(exited)");
		return -1;
	}
	out[n] = '\0';
	return 0;
}

/* Fill out[] with the best executable path we have for the event's process.
 * Returns where it came from: "exec-record", "cache" or "proc". */
static const char *resolve_exe(const struct event *e, char *out, size_t outsz)
{
	if ((e->flags & EVF_EXEC_KNOWN) && e->exe[0]) {
		snprintf(out, outsz, "%s", e->exe);
		return "exec-record";
	}
	struct exe_slot *s = &exe_cache[e->pid % EXE_CACHE_SLOTS];
	if (e->start_ns && s->pid == e->pid && s->start_ns == e->start_ns) {
		snprintf(out, outsz, "%s", s->path);
		return "cache";
	}
	if (exe_from_proc(e->pid, out, outsz) == 0 && e->start_ns) {
		s->pid = e->pid;
		s->start_ns = e->start_ns;
		snprintf(s->path, sizeof(s->path), "%s", out);
	}
	return "proc";
}

/* ---------------------------------------------------------------- output -- */

static void now_iso(char *out, int outsz)
{
	struct timespec ts;
	struct tm tm;
	clock_gettime(CLOCK_REALTIME, &ts);
	gmtime_r(&ts.tv_sec, &tm);
	size_t n = strftime(out, outsz, "%Y-%m-%dT%H:%M:%S", &tm);
	snprintf(out + n, outsz - n, ".%03ldZ", ts.tv_nsec / 1000000);
}

/* Microseconds from the kernel event (bpf_ktime_get_ns = CLOCK_MONOTONIC) to now. */
static long long latency_us(const struct event *e)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	long long now = (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec;
	return (now - (long long)e->ts_ns) / 1000;
}

/* Fields every alert starts with: time, verdict, who did it. */
static void emit_head(struct jbuf *j, const struct event *e, const struct cg_verdict *v,
		      const char *event_name)
{
	char ts[40], exe[PATH_LEN], taint[128], ident[64];
	const char *exe_src = resolve_exe(e, exe, sizeof(exe));

	now_iso(ts, sizeof(ts));
	jb_begin(j);
	jb_str(j, "ts", ts);
	jb_str(j, "verdict", v->verdict);
	jb_str(j, "severity", cg_severity_name(v->severity));
	jb_str(j, "technique", v->technique);
	jb_str(j, "event", event_name);
	jb_str(j, "process", e->comm);
	jb_num(j, "pid", e->pid);
	jb_num(j, "uid", e->uid);
	jb_str(j, "exe", exe);
	jb_str(j, "exe_source", exe_src);
	if (e->flags & EVF_SCRIPT)
		jb_str(j, "interpreter", e->interp);
	snprintf(ident, sizeof(ident), "%u:%u/%llu", e->exe_dev >> 20, e->exe_dev & 0xfffff,
		 (unsigned long long)e->exe_ino);
	if (e->exe_ino)
		jb_str(j, "exe_identity", ident);       /* major:minor/inode of the launch file */
	jb_bool(j, "trusted", (e->flags & EVF_TRUSTED) != 0);
	if (e->flags & EVF_TAINTED) {
		cg_taint_reasons(e->taint, taint, sizeof(taint));
		jb_str(j, "taint", taint);
	}
}

static void emit_tail(struct jbuf *j, const struct event *e, const struct cg_verdict *v)
{
	jb_num(j, "latency_us", latency_us(e));
	jb_str(j, "detail", v->detail);
	jb_end(j);
	fwrite(j->buf, 1, j->len, stdout);
}

/* ------------------------------------------------------------- handlers -- */

static void handle_net(const struct event *e)
{
	char ip[INET6_ADDRSTRLEN], dest[64];
	struct cg_http http;
	struct cg_verdict v;
	struct jbuf j;
	int have_http = 0;
	enum cg_endpoint ep;

	if (e->flags & EVF_IPV6) {
		inet_ntop(AF_INET6, e->daddr6, ip, sizeof(ip));
		snprintf(dest, sizeof(dest), "[%s]:%u", ip, e->dport);
		ep = cg_endpoint_of6(e->daddr6);
	} else {
		inet_ntop(AF_INET, &e->daddr, ip, sizeof(ip));
		snprintf(dest, sizeof(dest), "%s:%u", ip, e->dport);
		ep = cg_endpoint_of(e->daddr);
	}
	if (e->kind == EV_NET_SEND && e->payload_len)
		have_http = cg_parse_http(e->payload, e->payload_len, &http) == 0;

	cg_classify_net(ep, e->action == ACT_BLOCKED, (e->flags & EVF_TRUSTED) != 0,
			(e->flags & EVF_TAINTED) != 0, have_http ? &http : NULL, &v);

	emit_head(&j, e, &v, e->kind == EV_NET_SEND ? "credential_endpoint_request"
						     : "credential_endpoint_connect");
	jb_str(&j, "endpoint", cg_endpoint_name(ep));
	jb_str(&j, "dest", dest);
	jb_str(&j, "method", have_http ? http.method : "");
	jb_str(&j, "http_path", have_http ? http.path : "");
	jb_str(&j, "imds_version", v.imds_version);
	emit_tail(&j, e, &v);
}

static void handle_file(const struct event *e)
{
	struct cg_verdict v;
	struct jbuf j;
	const char *path = e->aux < (unsigned)n_watch_paths ? watch_paths[e->aux] : "(unknown)";

	cg_classify_file((e->flags & EVF_TRUSTED) != 0, (e->flags & EVF_TAINTED) != 0, &v);
	emit_head(&j, e, &v, "credential_file_open");
	jb_str(&j, "file", path);
	emit_tail(&j, e, &v);
}

static void handle_proc(const struct event *e)
{
	struct cg_verdict v;
	struct jbuf j;
	char texe[PATH_LEN];

	exe_from_proc(e->target_pid, texe, sizeof(texe));
	if (e->kind == EV_PROC_ENV) {
		cg_classify_proc_env((e->flags & EVF_TRUSTED) != 0, (e->flags & EVF_TAINTED) != 0, &v);
		emit_head(&j, e, &v, "proc_environ_read");
	} else {
		cg_classify_proc_mem(e->action == ACT_BLOCKED, e->aux, e->target_pid == (unsigned)getpid(), &v);
		emit_head(&j, e, &v, "process_memory_access");
		jb_str(&j, "syscall", cg_syscall_name(e->aux));
	}
	jb_num(&j, "target_pid", e->target_pid);
	jb_str(&j, "target_exe", texe);
	emit_tail(&j, e, &v);
}

static void handle_tamper(const struct event *e)
{
	struct cg_verdict v;
	struct jbuf j;

	cg_classify_tamper(e->aux, &v);
	emit_head(&j, e, &v, "agent_tamper");
	if (e->aux & 0x10000)
		jb_num(&j, "bpf_cmd", e->aux & 0xffff);
	else
		jb_str(&j, "signal", cg_signal_name(e->aux));
	emit_tail(&j, e, &v);
}

static int handle_event(void *ctx, void *data, size_t len)
{
	(void)ctx;
	if (len < sizeof(struct event))
		return 0;
	const struct event *e = data;
	g_received++;
	switch (e->kind) {
	case EV_NET_SEND:
	case EV_NET_CONNECT: handle_net(e); break;
	case EV_FILE_OPEN:   handle_file(e); break;
	case EV_PROC_ENV:
	case EV_PROC_MEM:    handle_proc(e); break;
	case EV_TAMPER:      handle_tamper(e); break;
	default: break;
	}
	return 0;
}

/* ---------------------------------------------------------- file maps -- */

/* Every user's home directory (for "~/" in watch_file). */
static int list_homes(char homes[][CG_PATH_MAX], int max)
{
	int n = 0;
	struct passwd *pw;
	struct stat st;
	setpwent();
	while ((pw = getpwent()) && n < max) {
		if (!pw->pw_dir || !strcmp(pw->pw_dir, "/") || stat(pw->pw_dir, &st) || !S_ISDIR(st.st_mode))
			continue;
		int dup = 0;
		for (int i = 0; i < n; i++)
			dup |= !strcmp(homes[i], pw->pw_dir);
		if (!dup)
			snprintf(homes[n++], CG_PATH_MAX, "%s", pw->pw_dir);
	}
	endpwent();
	return n;
}

static int watch_id(const char *path)
{
	for (int i = 0; i < n_watch_paths; i++)
		if (!strcmp(watch_paths[i], path))
			return i;
	if (n_watch_paths >= MAX_WATCH)
		return -1;
	snprintf(watch_paths[n_watch_paths], CG_PATH_MAX, "%.*s", CG_PATH_MAX - 1, path);
	return n_watch_paths++;
}

/* Make map hold exactly keys[0..n): delete entries that are gone, add new. */
static void sync_map(struct bpf_map *map, struct file_key *keys, void *vals, size_t valsz, int n)
{
	struct file_key cur, next;
	int fd = bpf_map__fd(map);
	int has = bpf_map_get_next_key(fd, NULL, &cur) == 0;
	while (has) {
		has = bpf_map_get_next_key(fd, &cur, &next) == 0;
		int keep = 0;
		for (int i = 0; i < n && !keep; i++)
			keep = !memcmp(&keys[i], &cur, sizeof(cur));
		if (!keep)
			bpf_map_delete_elem(fd, &cur);
		cur = next;
	}
	for (int i = 0; i < n; i++)
		bpf_map_update_elem(fd, &keys[i], (char *)vals + i * valsz, BPF_ANY);
}

/* Resolve allow_exec and watch_file paths to kernel identities and load them
 * into the trusted_files / watched_files maps. verbose: print what was found. */
static void sync_file_maps(struct credguard_bpf *skel, int verbose)
{
	static struct file_key tkeys[CG_MAX_ENTRIES], wkeys[MAX_WATCH];
	static __u8 tvals[CG_MAX_ENTRIES];
	static __u32 wvals[MAX_WATCH];
	static char homes[256][CG_PATH_MAX], exp[256][CG_PATH_MAX];
	int nt = 0, nw = 0;

	for (int i = 0; i < g_cfg.n_allow; i++) {
		if (cg_kernel_file_id(g_cfg.allow_exec[i], &tkeys[nt], 1) == 0) {
			if (verbose)
				fprintf(stderr, "[credguard] trusted  %-45s dev %u:%u inode %llu gen %s%u\n",
					g_cfg.allow_exec[i], tkeys[nt].dev >> 20, tkeys[nt].dev & 0xfffff,
					(unsigned long long)tkeys[nt].ino,
					tkeys[nt].gen == GEN_ANY ? "any/" : "", tkeys[nt].gen);
			tvals[nt++] = 1;
		}
	}
	int nh = list_homes(homes, 256);
	const char *hp[256];
	for (int i = 0; i < nh; i++)
		hp[i] = homes[i];
	for (int i = 0; i < g_cfg.n_watch; i++) {
		int ne = cg_expand_home(g_cfg.watch_file[i], hp, nh, exp, 256);
		for (int k = 0; k < ne && nw < MAX_WATCH; k++) {
			if (cg_kernel_file_id(exp[k], &wkeys[nw], 0) != 0)
				continue;          /* does not exist (yet) */
			int id = watch_id(exp[k]);
			if (id < 0)
				continue;
			if (verbose)
				fprintf(stderr, "[credguard] watching %s\n", exp[k]);
			wvals[nw++] = id;
		}
	}
	/* Pre-filter bits (see watch_bloom in the BPF code): set the new bits
	 * before the map changes, so a watched file is never filtered out. Old
	 * bits stay until the next rescan; they only cost a hash lookup. */
	__u64 bloom[64] = {};
	for (int i = 0; i < nw; i++)
		bloom[(wkeys[i].ino >> 6) & 63] |= 1ULL << (wkeys[i].ino & 63);
	for (int i = 0; i < 64; i++)
		skel->bss->watch_bloom[i] |= bloom[i];
	sync_map(skel->maps.trusted_files, tkeys, tvals, sizeof(tvals[0]), nt);
	sync_map(skel->maps.watched_files, wkeys, wvals, sizeof(wvals[0]), nw);
	for (int i = 0; i < 64; i++)
		skel->bss->watch_bloom[i] = bloom[i];
}

/* ------------------------------------------------------------ heartbeat -- */

static int mkdir_parent(const char *path)
{
	char dir[CG_PATH_MAX];
	snprintf(dir, sizeof(dir), "%s", path);
	for (char *p = dir + 1; *p; p++) {
		if (*p != '/')
			continue;
		*p = '\0';
		if (mkdir(dir, 0755) && errno != EEXIST)
			return -1;
		*p = '/';
	}
	return 0;
}

/* Sum one per-CPU counter from the stats map. */
static unsigned long long read_stat(struct credguard_bpf *skel, __u32 idx)
{
	int ncpu = libbpf_num_possible_cpus();
	unsigned long long total = 0;
	if (ncpu <= 0)
		return 0;
	__u64 *vals = calloc(ncpu, sizeof(__u64));
	if (vals && bpf_map__lookup_elem(skel->maps.stats, &idx, sizeof(idx), vals,
					 sizeof(__u64) * ncpu, 0) == 0)
		for (int i = 0; i < ncpu; i++)
			total += vals[i];
	free(vals);
	return total;
}

/* Write the heartbeat atomically (temp file + rename). */
static void write_heartbeat(struct credguard_bpf *skel)
{
	char tmp[CG_PATH_MAX + 8];
	snprintf(tmp, sizeof(tmp), "%s.tmp", g_cfg.heartbeat_file);
	FILE *f = fopen(tmp, "w");
	if (!f)
		return;
	fprintf(f, "{\"time\":%lld,\"pid\":%d,\"mode\":\"%s\",\"events\":%llu,\"dropped\":%llu}\n",
		(long long)time(NULL), getpid(), g_cfg.enforce ? "enforce" : "monitor",
		read_stat(skel, ST_EVENTS), read_stat(skel, ST_DROPS));
	fclose(f);
	rename(tmp, g_cfg.heartbeat_file);
}

/* --------------------------------------------------------------- tamper -- */

/* Print a TAMPER alert from a pinned tamper record (previous kill of the agent). */
static void report_tamper_rec(const struct tamper_rec *r, const char *source)
{
	struct cg_verdict v;
	struct jbuf j;
	char ts[40];
	struct timespec boot, real;

	cg_classify_tamper(r->sig, &v);
	clock_gettime(CLOCK_BOOTTIME, &boot);
	clock_gettime(CLOCK_REALTIME, &real);
	time_t when = real.tv_sec - (boot.tv_sec - (time_t)(r->boot_ns / 1000000000ULL));
	struct tm tm;
	gmtime_r(&when, &tm);
	strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", &tm);

	jb_begin(&j);
	jb_str(&j, "ts", ts);             /* when the attack happened, not now */
	jb_str(&j, "verdict", v.verdict);
	jb_str(&j, "severity", cg_severity_name(v.severity));
	jb_str(&j, "technique", v.technique);
	jb_str(&j, "event", "agent_tamper");
	jb_str(&j, "source", source);
	jb_str(&j, "process", r->comm);
	jb_num(&j, "pid", r->sender_pid);
	jb_str(&j, "exe", r->exe);
	jb_str(&j, "signal", cg_signal_name(r->sig));
	jb_str(&j, "detail", v.detail);
	jb_end(&j);
	fwrite(j.buf, 1, j.len, stdout);
	fflush(stdout);
}

/* At start-up: did someone kill or freeze the previous agent? */
static void check_previous_tamper(struct credguard_bpf *skel)
{
	__u32 k = 0;
	struct tamper_rec r;
	if (bpf_map__lookup_elem(skel->maps.cg_tamper_log, &k, sizeof(k), &r, sizeof(r), 0))
		return;
	if (r.count && (r.sig == 9 || r.sig == 19))
		report_tamper_rec(&r, "previous-agent-instance");
	memset(&r, 0, sizeof(r));  /* reported: clear it */
	bpf_map__update_elem(skel->maps.cg_tamper_log, &k, sizeof(k), &r, sizeof(r), 0);
}

/* ------------------------------------------------------------- watchdog -- */

/*
 * Separate process: alert when the agent's heartbeat goes stale, and say who
 * killed it if the kernel recorded that in the pinned tamper map.
 */
static int run_watchdog(int stale_secs)
{
	int was_alive = -1;
	fprintf(stderr, "[credguard-watchdog] watching %s (stale after %d s)\n", g_cfg.heartbeat_file, stale_secs);
	while (!stop) {
		long long hb = 0;
		int pid = 0;
		FILE *f = fopen(g_cfg.heartbeat_file, "r");
		if (f) {
			if (fscanf(f, "{\"time\":%lld,\"pid\":%d", &hb, &pid) != 2)
				hb = 0;
			fclose(f);
		}
		int alive = hb && time(NULL) - hb <= stale_secs && pid > 0 && kill(pid, 0) == 0;
		if (alive != was_alive && was_alive != -1) {
			struct jbuf j;
			char ts[40];
			now_iso(ts, sizeof(ts));
			jb_begin(&j);
			jb_str(&j, "ts", ts);
			jb_str(&j, "verdict", alive ? "INFO" : "TAMPER");
			jb_str(&j, "severity", alive ? "info" : "critical");
			jb_str(&j, "technique", "T1562.001");
			jb_str(&j, "event", alive ? "agent_running" : "agent_stopped");
			jb_num(&j, "agent_pid", pid);
			jb_num(&j, "heartbeat_age_s", hb ? (long long)(time(NULL) - hb) : -1);
			jb_str(&j, "detail", alive ? "agent heartbeat is back"
					      : "agent heartbeat stopped: credential protection is OFF");
			jb_end(&j);
			fwrite(j.buf, 1, j.len, stdout);
			fflush(stdout);
			if (!alive) {
				/* who did it? (pinned map survives the agent) */
				int fd = bpf_obj_get(TAMPER_PIN);
				struct tamper_rec r;
				__u32 k = 0;
				if (fd >= 0 && bpf_map_lookup_elem(fd, &k, &r) == 0 && r.count && r.sig)
					report_tamper_rec(&r, "kernel-tamper-record");
				if (fd >= 0)
					close(fd);
			}
		}
		was_alive = alive;
		sleep(1);
	}
	return 0;
}

/* --------------------------------------------------------------- setup -- */

static int libbpf_quiet(enum libbpf_print_level lvl, const char *f, va_list a)
{
	if (lvl == LIBBPF_DEBUG)
		return 0;
	return vfprintf(stderr, f, a);
}

/* Is BPF LSM active? (needs "bpf" in the kernel's lsm= list) */
static int lsm_bpf_enabled(void)
{
	char buf[256] = "";
	FILE *f = fopen("/sys/kernel/security/lsm", "r");
	if (!f)
		return 0;
	if (!fgets(buf, sizeof(buf), f))
		buf[0] = '\0';
	fclose(f);
	for (char *t = strtok(buf, ",\n"); t; t = strtok(NULL, ",\n"))
		if (!strcmp(t, "bpf"))
			return 1;
	return 0;
}

static struct {
	int mode_override;     /* -1 none, 0 monitor, 1 enforce */
	const char *config;
	const char *cgroup;
	int watchdog;
	int stale;
} opts = { -1, NULL, "/sys/fs/cgroup", 0, 3 };

static const struct argp_option options[] = {
	{ "config", 'f', "FILE", 0, "Configuration file (default " DEFAULT_CONFIG " if present)", 0 },
	{ "enforce", 'e', 0, 0, "Block untrusted credential access (overrides the config)", 0 },
	{ "monitor", 'm', 0, 0, "Only report (overrides the config)", 0 },
	{ "cgroup", 'c', "PATH", 0, "cgroup v2 mount for the fallback enforce hook", 0 },
	{ "watchdog", 'w', 0, 0, "Run the watchdog instead of the agent", 0 },
	{ "stale", 's', "SECONDS", 0, "Watchdog: heartbeat age that counts as stopped (default 3)", 0 },
	{ 0 },
};
static error_t parse_opt(int key, char *arg, struct argp_state *state)
{
	(void)state;
	switch (key) {
	case 'f': opts.config = arg; break;
	case 'e': opts.mode_override = 1; break;
	case 'm': opts.mode_override = 0; break;
	case 'c': opts.cgroup = arg; break;
	case 'w': opts.watchdog = 1; break;
	case 's': opts.stale = atoi(arg) > 0 ? atoi(arg) : 3; break;
	default: return ARGP_ERR_UNKNOWN;
	}
	return 0;
}
static const struct argp argp = { options, parse_opt, 0,
	"CredGuard - runtime cloud credential-theft detector and blocker.", 0, 0, 0 };

/*
 * Number of parameters of a kernel function, from the kernel's BTF (-1 if not
 * found). Used to check that an LSM hook has the signature our program was
 * written for: security_bpf() gained a 4th parameter ("bool kernel") in recent
 * kernels, and a BPF program that reads a parameter the kernel does not have
 * is rejected - which would stop the whole agent from loading.
 */
static int kernel_func_params(const char *name)
{
	struct btf *btf = btf__load_vmlinux_btf();
	int n = -1;
	if (!btf)
		return -1;
	int id = btf__find_by_name_kind(btf, name, BTF_KIND_FUNC);
	if (id > 0) {
		const struct btf_type *fn = btf__type_by_id(btf, id);
		const struct btf_type *proto = btf__type_by_id(btf, fn->type);
		if (proto && btf_is_func_proto(proto))
			n = btf_vlen(proto);
	}
	btf__free(btf);
	return n;
}

/* The LSM programs: switched off together when BPF LSM is not active. */
static void set_lsm_autoload(struct credguard_bpf *skel, bool on)
{
	struct bpf_program *lsm[] = {
		skel->progs.cg_exec_start, skel->progs.cg_sock_connect, skel->progs.cg_file_open,
		skel->progs.cg_ptrace_check, skel->progs.cg_task_kill, skel->progs.cg_bpf_cmd,
	};
	for (size_t i = 0; i < sizeof(lsm) / sizeof(lsm[0]); i++)
		bpf_program__set_autoload(lsm[i], on);
	bpf_program__set_autoload(skel->progs.cg_connect4, !on);
}

int main(int argc, char **argv)
{
	char err[256];
	argp_parse(&argp, argc, argv, 0, 0, 0);
	libbpf_set_print(libbpf_quiet);

	cg_config_defaults(&g_cfg);
	const char *cfg_path = opts.config;
	if (!cfg_path && access(DEFAULT_CONFIG, R_OK) == 0)
		cfg_path = DEFAULT_CONFIG;
	if (cfg_path && cg_config_load(&g_cfg, cfg_path, err, sizeof(err))) {
		fprintf(stderr, "config error: %s: %s\n", cfg_path, err);
		return 2;
	}
	if (opts.mode_override >= 0)
		g_cfg.enforce = opts.mode_override;

	struct sigaction sa = { .sa_sigaction = on_signal, .sa_flags = SA_SIGINFO };
	sigemptyset(&sa.sa_mask);
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);

	if (opts.watchdog)
		return run_watchdog(opts.stale);

	struct credguard_bpf *skel = credguard_bpf__open();
	if (!skel) {
		fprintf(stderr, "failed to open BPF object\n");
		return 1;
	}

	/* Tell the kernel which PID namespace to report PIDs in, so they match the
	 * /proc view the daemon resolves (matters on WSL and inside containers). */
	struct stat ns;
	if (stat("/proc/self/ns/pid", &ns) == 0) {
		skel->rodata->pidns_dev = ns.st_dev;
		skel->rodata->pidns_ino = ns.st_ino;
	}

	/* Without BPF LSM: no LSM programs; cgroup/connect4 does enforcement and
	 * the exec tracepoint identifies the final executable instead. */
	int have_lsm = lsm_bpf_enabled();
	set_lsm_autoload(skel, have_lsm);
	/* optional hook: only on kernels whose security_bpf() matches (4 params) */
	if (have_lsm && kernel_func_params("bpf_lsm_bpf") != 4) {
		bpf_program__set_autoload(skel->progs.cg_bpf_cmd, false);
		fprintf(stderr, "[credguard] note: this kernel's bpf LSM hook has a different signature; "
			"BPF-detach tamper detection is off (signals and ptrace still covered)\n");
	}

	if (credguard_bpf__load(skel)) {
		fprintf(stderr, "failed to load BPF object (run as root; see README troubleshooting)\n");
		credguard_bpf__destroy(skel);
		return 1;
	}

	/* Tell the kernel our own PID (as it sees it) before anything is attached. */
	LIBBPF_OPTS(bpf_test_run_opts, run);
	if (bpf_prog_test_run_opts(bpf_program__fd(skel->progs.cg_register_agent), &run))
		fprintf(stderr, "warning: could not register agent PID (%s)\n", strerror(errno));

	check_previous_tamper(skel);

	__u32 k = CFG_ENFORCE, enforce = g_cfg.enforce;
	bpf_map__update_elem(skel->maps.cfg, &k, sizeof(k), &enforce, sizeof(enforce), 0);
	sync_file_maps(skel, 1);

	if (credguard_bpf__attach(skel)) {
		fprintf(stderr, "failed to attach BPF programs\n");
		credguard_bpf__destroy(skel);
		return 1;
	}

	int cg_fd = -1;
	struct bpf_link *cg_link = NULL;
	if (!have_lsm) {
		cg_fd = open(opts.cgroup, O_RDONLY);
		if (cg_fd >= 0)
			cg_link = bpf_program__attach_cgroup(skel->progs.cg_connect4, cg_fd);
		if (!cg_link)
			fprintf(stderr, "warning: could not attach fallback connect4 enforce hook\n");
	}

	struct ring_buffer *rb = ring_buffer__new(bpf_map__fd(skel->maps.events),
						  handle_event, NULL, NULL);
	if (!rb) {
		fprintf(stderr, "failed to create ring buffer\n");
		goto cleanup;
	}

	mkdir_parent(g_cfg.heartbeat_file);
	fprintf(stderr, "[credguard] running in %s mode (BPF LSM %s, config %s). Ctrl-C to stop.\n",
		g_cfg.enforce ? "ENFORCE" : "MONITOR", have_lsm ? "on" : "off - fallback",
		cfg_path ? cfg_path : "built-in defaults");

	/*
	 * Urgent events wake us immediately. Low-severity events are submitted
	 * without a wake-up, so after every poll (100 ms timeout) we also drain
	 * whatever is waiting with ring_buffer__consume().
	 */
	time_t last_hb = 0, last_scan = time(NULL);
	while (!stop) {
		int err2 = ring_buffer__poll(rb, 100);
		if (err2 < 0 && err2 != -EINTR) {
			fprintf(stderr, "poll error %d\n", err2);
			break;
		}
		ring_buffer__consume(rb);
		fflush(stdout);
		time_t now = time(NULL);
		if (now - last_hb >= g_cfg.heartbeat_secs) {
			write_heartbeat(skel);
			last_hb = now;
		}
		if (now - last_scan >= g_cfg.rescan_secs) {
			sync_file_maps(skel, 0);   /* new / replaced credential files */
			last_scan = now;
		}
	}
	ring_buffer__consume(rb);
	fflush(stdout);

	fprintf(stderr, "\n[credguard] shutting down (%s from pid %d). events=%llu received=%llu dropped=%llu wakeups=%llu\n",
		cg_signal_name(stop_sig), (int)stop_sender, read_stat(skel, ST_EVENTS), g_received,
		read_stat(skel, ST_DROPS), read_stat(skel, ST_WAKEUPS));
	unlink(g_cfg.heartbeat_file);
	ring_buffer__free(rb);
cleanup:
	if (cg_link)
		bpf_link__destroy(cg_link);
	if (cg_fd >= 0)
		close(cg_fd);
	credguard_bpf__destroy(skel);
	return 0;
}
