// SPDX-License-Identifier: GPL-2.0
/* CredGuard configuration parser (see config.h for the file format). */
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "config.h"

static void copy_str(char *dst, size_t dstsz, const char *src)
{
	snprintf(dst, dstsz, "%s", src);
}

void cg_config_clear_lists(struct cg_config *c)
{
	c->n_allow = 0;
	c->n_watch = 0;
}

void cg_config_defaults(struct cg_config *c)
{
	static const char *allow[] = {
		"/usr/bin/aws",                 /* AWS CLI (v1 is a Python script) */
		"/usr/local/bin/aws",           /* AWS CLI v2 bundle */
		"/usr/bin/amazon-ssm-agent",
		"/usr/bin/amazon-cloudwatch-agent",
	};
	static const char *watch[] = {
		"~/.aws/credentials",
		"~/.aws/config",
		"/var/run/secrets/kubernetes.io/serviceaccount/token",
		"/var/run/secrets/eks.amazonaws.com/serviceaccount/token",
	};

	memset(c, 0, sizeof(*c));
	for (size_t i = 0; i < sizeof(allow) / sizeof(allow[0]); i++)
		copy_str(c->allow_exec[c->n_allow++], CG_PATH_MAX, allow[i]);
	for (size_t i = 0; i < sizeof(watch) / sizeof(watch[0]); i++)
		copy_str(c->watch_file[c->n_watch++], CG_PATH_MAX, watch[i]);
	copy_str(c->heartbeat_file, CG_PATH_MAX, "/run/credguard/heartbeat");
	c->heartbeat_secs = 1;
	c->rescan_secs = 10;
}

/* Trim leading and trailing white space in place; returns the new start. */
static char *trim(char *s)
{
	while (isspace((unsigned char)*s))
		s++;
	char *end = s + strlen(s);
	while (end > s && isspace((unsigned char)end[-1]))
		*--end = '\0';
	return s;
}

/* Turn a relative path into base_dir/path. "~/" and "/" paths are kept. */
static int resolve_path(const struct cg_config *c, const char *in, char *out, size_t outsz)
{
	int n;
	if (in[0] == '/' || (in[0] == '~' && in[1] == '/') || c->base_dir[0] == '\0')
		n = snprintf(out, outsz, "%s", in);
	else
		n = snprintf(out, outsz, "%s/%s", c->base_dir, in);
	return (n < 0 || (size_t)n >= outsz) ? -1 : 0;
}

static int parse_int(const char *v, int lo, int hi, int *out)
{
	char *end;
	errno = 0;
	long x = strtol(v, &end, 10);
	if (errno || *v == '\0' || *end != '\0' || x < lo || x > hi)
		return -1;
	*out = (int)x;
	return 0;
}

int cg_config_parse_line(struct cg_config *c, const char *line, int lineno,
			 char *err, size_t errsz)
{
	char buf[512];
	char path[CG_PATH_MAX];

	if (strlen(line) >= sizeof(buf)) {
		snprintf(err, errsz, "line %d: line too long", lineno);
		return -1;
	}
	copy_str(buf, sizeof(buf), line);
	char *hash = strchr(buf, '#');
	if (hash)
		*hash = '\0';                  /* comment to end of line */
	char *s = trim(buf);
	if (*s == '\0')
		return 0;                      /* blank or comment-only line */

	char *eq = strchr(s, '=');
	if (!eq) {
		snprintf(err, errsz, "line %d: expected 'key = value'", lineno);
		return -1;
	}
	*eq = '\0';
	char *key = trim(s), *val = trim(eq + 1);
	if (*val == '\0') {
		snprintf(err, errsz, "line %d: '%s' has no value", lineno, key);
		return -1;
	}

	if (!strcmp(key, "mode")) {
		if (!strcmp(val, "monitor"))
			c->enforce = 0;
		else if (!strcmp(val, "enforce"))
			c->enforce = 1;
		else {
			snprintf(err, errsz, "line %d: mode must be 'monitor' or 'enforce', not '%s'", lineno, val);
			return -1;
		}
		return 0;
	}

	if (!strcmp(key, "allow_exec") || !strcmp(key, "watch_file")) {
		int is_allow = key[0] == 'a';
		int *n = is_allow ? &c->n_allow : &c->n_watch;
		if (*n >= CG_MAX_ENTRIES) {
			snprintf(err, errsz, "line %d: too many %s entries (max %d)", lineno, key, CG_MAX_ENTRIES);
			return -1;
		}
		if (is_allow && val[0] == '~') {
			snprintf(err, errsz, "line %d: allow_exec needs a fixed path, not '~'", lineno);
			return -1;
		}
		if (resolve_path(c, val, path, sizeof(path))) {
			snprintf(err, errsz, "line %d: path too long", lineno);
			return -1;
		}
		copy_str(is_allow ? c->allow_exec[*n] : c->watch_file[*n], CG_PATH_MAX, path);
		(*n)++;
		return 0;
	}

	if (!strcmp(key, "heartbeat_file")) {
		if (resolve_path(c, val, c->heartbeat_file, sizeof(c->heartbeat_file))) {
			snprintf(err, errsz, "line %d: path too long", lineno);
			return -1;
		}
		return 0;
	}
	if (!strcmp(key, "heartbeat_secs") || !strcmp(key, "rescan_secs")) {
		int *dst = key[0] == 'h' ? &c->heartbeat_secs : &c->rescan_secs;
		if (parse_int(val, 1, key[0] == 'h' ? 60 : 3600, dst)) {
			snprintf(err, errsz, "line %d: %s must be a whole number in range, not '%s'", lineno, key, val);
			return -1;
		}
		return 0;
	}

	snprintf(err, errsz, "line %d: unknown key '%s'", lineno, key);
	return -1;
}

int cg_config_load(struct cg_config *c, const char *path, char *err, size_t errsz)
{
	char line[1024];
	int lineno = 0;
	FILE *f = fopen(path, "r");

	if (!f) {
		snprintf(err, errsz, "cannot open %s: %s", path, strerror(errno));
		return -1;
	}
	/* relative paths in the file are relative to the file's directory */
	copy_str(c->base_dir, sizeof(c->base_dir), path);
	char *slash = strrchr(c->base_dir, '/');
	if (slash)
		*slash = '\0';
	else
		copy_str(c->base_dir, sizeof(c->base_dir), ".");

	cg_config_clear_lists(c);
	while (fgets(line, sizeof(line), f)) {
		lineno++;
		line[strcspn(line, "\n")] = '\0';
		if (cg_config_parse_line(c, line, lineno, err, errsz)) {
			fclose(f);
			return -1;
		}
	}
	fclose(f);
	return 0;
}

int cg_expand_home(const char *pattern, const char *const *homes, int n_homes,
		   char out[][CG_PATH_MAX], int max)
{
	int n = 0;
	if (pattern[0] != '~' || pattern[1] != '/') {
		if (max > 0) {
			copy_str(out[0], CG_PATH_MAX, pattern);
			n = 1;
		}
		return n;
	}
	for (int i = 0; i < n_homes && n < max; i++) {
		const char *h = homes[i];
		size_t hl = strlen(h);
		while (hl > 1 && h[hl - 1] == '/')
			hl--;                       /* "/root/" -> "/root" */
		int w = snprintf(out[n], CG_PATH_MAX, "%.*s%s", (int)hl, h, pattern + 1);
		if (w > 0 && w < CG_PATH_MAX)
			n++;
	}
	return n;
}
