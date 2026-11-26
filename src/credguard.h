/* Shared definitions between the eBPF kernel programs and the user-space daemon.
 *
 * This is the "contract" between the two halves of CredGuard: the kernel fills
 * struct event and pushes it through the ring buffer; the daemon reads exactly
 * the same layout. Change both sides together.
 */
#ifndef CREDGUARD_H
#define CREDGUARD_H

#ifndef __VMLINUX_H__          /* user space: kernel types come from here */
#include <linux/types.h>
#endif

#define TASK_COMM_LEN 16
#define PAYLOAD_LEN   256   /* bytes of the HTTP request copied by the send hook */
#define PATH_LEN      160   /* executable / file paths carried in events         */

/* Credential endpoints watched on the network (IPv4, network byte order is
 * applied in the BPF code with bpf_htonl). */
#define IP_AWS_IMDS 0xA9FEA9FE  /* 169.254.169.254 EC2 instance metadata        */
#define IP_ECS_CRED 0xA9FEAA02  /* 169.254.170.2   ECS task credential endpoint */
#define IP_EKS_POD  0xA9FEAA17  /* 169.254.170.23  EKS Pod Identity agent       */
/* fd00:ec2::254 - the IMDS IPv6 address on Nitro instances */
#define IP6_AWS_IMDS { 0xfd, 0x00, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54 }

/* event.kind */
enum cg_event_kind {
	EV_NET_SEND    = 1, /* request bytes sent to a credential endpoint (send hook) */
	EV_NET_CONNECT = 2, /* connect() to a credential endpoint (enforcement hook)   */
	EV_FILE_OPEN   = 3, /* a watched credential file was opened                    */
	EV_PROC_ENV    = 4, /* /proc/<pid>/environ of another process was opened       */
	EV_PROC_MEM    = 5, /* ptrace attach, process_vm_readv or /proc/<pid>/mem      */
	EV_TAMPER      = 6, /* signal to the agent / BPF detach by another process     */
};

/* event.action */
#define ACT_OBSERVE 0  /* access seen and allowed to continue                 */
#define ACT_BLOCKED 1  /* access denied by the kernel (enforce mode)          */

/* event.flags */
#define EVF_URGENT     0x01 /* kernel thinks this is critical: woke user space now   */
#define EVF_EXEC_KNOWN 0x02 /* exe[] came from the kernel's exec record of the process */
#define EVF_TRUSTED    0x04 /* launch file is on the allowlist (kernel decision)      */
#define EVF_TAINTED    0x08 /* trusted file, but its exec env / ptrace made it unsafe */
#define EVF_SCRIPT     0x10 /* launch file is a script; interp[] holds the interpreter */
#define EVF_IPV6       0x20 /* destination is in daddr6[] (IPv6 or v4-mapped)    */

/* event.taint: why a trusted process is no longer trusted */
#define TAINT_ENV       0x01 /* exec'd with LD_PRELOAD / PYTHONPATH / ... set     */
#define TAINT_PTRACE    0x02 /* another process attached to it / read its memory   */
#define TAINT_ENV_SCAN  0x04 /* environment too large to check: fail closed        */

/* cfg map indexes */
#define CFG_ENFORCE 0

/*
 * Identifies a file by the kernel's own identity, not by its name or path:
 * (device, inode number, inode generation). Copying or renaming a file gives a
 * new inode, so it cannot inherit trust; the generation number changes when
 * an inode number is reused for a new file. Used as the key of the
 * trusted_files map (gen filled in, or GEN_ANY if the filesystem cannot report
 * it) and of the watched_files map (gen always 0).
 */
struct file_key {
	__u64 ino;
	__u32 dev;   /* kernel dev_t: (major << 20) | minor */
	__u32 gen;
};
#define GEN_ANY 0xffffffffu

/* Last attempt to stop the agent. Kept in a map pinned to /sys/fs/bpf, so it
 * survives a kill -9 of the agent and can be reported afterwards. */
struct tamper_rec {
	__u64 count;               /* attempts seen since the map was created  */
	__u64 boot_ns;             /* bpf_ktime_get_boot_ns() of the last one  */
	__u32 sender_pid;          /* global PID of the sender                 */
	__u32 sig;                 /* signal number                            */
	char  comm[TASK_COMM_LEN];
	char  exe[PATH_LEN];
};

struct event {
	__u64 ts_ns;                 /* bpf_ktime_get_ns() when the event was made     */
	__u64 start_ns;              /* process start time (key for the daemon's cache) */
	__u64 file_ino;              /* inode of the file involved (EV_FILE_OPEN)      */
	__u32 file_dev;              /* kernel dev_t of that file                      */
	__u32 pid;                   /* process id, in the daemon's PID namespace      */
	__u32 uid;
	__u32 daddr;                 /* destination IPv4, network byte order           */
	__u32 target_pid;            /* other process involved (PROC_*, TAMPER)        */
	__u32 aux;                   /* kind-specific: syscall nr, signal, bpf cmd ... */
	__u16 dport;                 /* destination port, host byte order              */
	__u16 payload_len;           /* bytes captured in payload[]                    */
	__u16 flags;                 /* EVF_*                                          */
	__u16 taint;                 /* TAINT_* (why trust was withdrawn)              */
	__u8  kind;                  /* enum cg_event_kind                             */
	__u8  action;                /* ACT_OBSERVE / ACT_BLOCKED                      */
	__u8  daddr6[16];            /* IPv6 destination when EVF_IPV6 is set          */
	__u64 exe_ino;               /* identity of the launch file (see file_key)     */
	__u32 exe_dev;
	__u32 exe_gen;
	char  comm[TASK_COMM_LEN];   /* process name (can be faked; for display)       */
	char  exe[PATH_LEN];         /* launch file path from the exec record          */
	char  interp[64];            /* interpreter when the launch file is a script   */
	char  payload[PAYLOAD_LEN];  /* first bytes of the HTTP request / file name    */
};

/* Per-CPU counters in the "stats" map, read by the daemon at exit. */
enum cg_stat {
	ST_EVENTS = 0,  /* events written to the ring buffer         */
	ST_DROPS,       /* events lost because the ring buffer was full */
	ST_WAKEUPS,     /* events that forced an immediate wake-up   */
	ST_MAX,
};

#endif /* CREDGUARD_H */
