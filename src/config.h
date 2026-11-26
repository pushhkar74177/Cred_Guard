/* CredGuard configuration file.
 *
 * Format: one "key = value" per line, '#' starts a comment, blank lines are
 * ignored. Keys:
 *
 *   mode             = monitor | enforce
 *   allow_exec       = /path   trusted launch file (repeatable). For a script
 *                              tool name the script (e.g. /usr/bin/aws), not
 *                              its interpreter.
 *   watch_file       = /path   credential file to watch (repeatable).
 *                              "~/x" means x in every user's home directory.
 *   heartbeat_file   = /path   written every second while the agent runs
 *   heartbeat_secs   = N       seconds between heartbeats (1..60)
 *   rescan_secs      = N       how often file identities are re-resolved
 *
 * Relative paths are taken relative to the directory of the config file.
 * Pure C, no I/O except cg_config_load(): unit tested in tests/test_config.c.
 */
#ifndef CG_CONFIG_H
#define CG_CONFIG_H

#include <stddef.h>

#define CG_MAX_ENTRIES 64
#define CG_PATH_MAX    160   /* same as PATH_LEN in credguard.h */

struct cg_config {
	int  enforce;                                 /* 0 monitor, 1 enforce   */
	int  n_allow;
	char allow_exec[CG_MAX_ENTRIES][CG_PATH_MAX];
	int  n_watch;
	char watch_file[CG_MAX_ENTRIES][CG_PATH_MAX];
	char heartbeat_file[CG_PATH_MAX];
	int  heartbeat_secs;
	int  rescan_secs;
	char base_dir[CG_PATH_MAX];                   /* dir of the config file */
};

/* Built-in defaults: monitor mode, the AWS tools and the usual AWS/Kubernetes
 * credential locations. Used when no config file is given. */
void cg_config_defaults(struct cg_config *c);

/* Clear the allow/watch lists (a config file replaces the defaults). */
void cg_config_clear_lists(struct cg_config *c);

/* Parse one line. Returns 0 if fine (or a comment/blank), -1 on error with a
 * message in err (which includes lineno). */
int cg_config_parse_line(struct cg_config *c, const char *line, int lineno,
			 char *err, size_t errsz);

/* Read a whole file. Returns 0 on success, -1 with a message in err. */
int cg_config_load(struct cg_config *c, const char *path, char *err, size_t errsz);

/*
 * Expand a watch_file pattern. "~/rest" becomes "<home>/rest" for every entry
 * of homes[]; anything else is copied as is. Returns how many paths were
 * written to out (at most max).
 */
int cg_expand_home(const char *pattern, const char *const *homes, int n_homes,
		   char out[][CG_PATH_MAX], int max);

#endif /* CG_CONFIG_H */
