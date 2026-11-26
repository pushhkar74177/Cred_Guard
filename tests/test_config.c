/* Unit tests for src/config.c: the allowlist / watch-list config parser. */
#include <stdlib.h>
#include <unistd.h>
#include "minitest.h"
#include "config.h"

static struct cg_config cfg;
static char err[256];

static int line(const char *s)
{
	return cg_config_parse_line(&cfg, s, 7, err, sizeof(err));
}

TEST(defaults)
{
	cg_config_defaults(&cfg);
	CHECK_INT(cfg.enforce, 0);
	CHECK(cfg.n_allow >= 1);
	CHECK_STR(cfg.allow_exec[0], "/usr/bin/aws");
	CHECK_STR(cfg.watch_file[0], "~/.aws/credentials");
	CHECK_INT(cfg.heartbeat_secs, 1);
}

TEST(comments_and_blanks)
{
	cg_config_defaults(&cfg);
	cg_config_clear_lists(&cfg);
	CHECK_INT(line(""), 0);
	CHECK_INT(line("   \t "), 0);
	CHECK_INT(line("# just a comment"), 0);
	CHECK_INT(line("   # indented comment"), 0);
	CHECK_INT(cfg.n_allow, 0);
}

TEST(keys_and_whitespace)
{
	cg_config_defaults(&cfg);
	cg_config_clear_lists(&cfg);
	CHECK_INT(line("mode = enforce"), 0);
	CHECK_INT(cfg.enforce, 1);
	CHECK_INT(line("  mode=monitor   # back to monitor"), 0);
	CHECK_INT(cfg.enforce, 0);
	CHECK_INT(line("allow_exec =   /usr/bin/aws   "), 0);
	CHECK_INT(cfg.n_allow, 1);
	CHECK_STR(cfg.allow_exec[0], "/usr/bin/aws");
	CHECK_INT(line("watch_file = ~/.aws/credentials"), 0);
	CHECK_STR(cfg.watch_file[0], "~/.aws/credentials");
	CHECK_INT(line("heartbeat_secs = 5"), 0);
	CHECK_INT(cfg.heartbeat_secs, 5);
	CHECK_INT(line("rescan_secs=30"), 0);
	CHECK_INT(cfg.rescan_secs, 30);
	CHECK_INT(line("heartbeat_file = /run/x/hb"), 0);
	CHECK_STR(cfg.heartbeat_file, "/run/x/hb");
}

TEST(errors)
{
	cg_config_defaults(&cfg);
	CHECK_INT(line("mode = block"), -1);
	CHECK(strstr(err, "line 7") != NULL);
	CHECK(strstr(err, "monitor") != NULL);
	CHECK_INT(line("colour = blue"), -1);
	CHECK(strstr(err, "unknown key 'colour'") != NULL);
	CHECK_INT(line("allow_exec"), -1);
	CHECK(strstr(err, "key = value") != NULL);
	CHECK_INT(line("allow_exec = "), -1);
	CHECK(strstr(err, "no value") != NULL);
	CHECK_INT(line("allow_exec = ~/bin/tool"), -1);       /* trust needs a fixed path */
	CHECK_INT(line("heartbeat_secs = 0"), -1);
	CHECK_INT(line("heartbeat_secs = 61"), -1);
	CHECK_INT(line("heartbeat_secs = 3x"), -1);
	CHECK_INT(line("rescan_secs = -1"), -1);
	char longline[600];
	memset(longline, 'a', sizeof(longline) - 1);
	longline[sizeof(longline) - 1] = '\0';
	CHECK_INT(line(longline), -1);
	CHECK(strstr(err, "too long") != NULL);
}

TEST(too_many_entries)
{
	cg_config_defaults(&cfg);
	cg_config_clear_lists(&cfg);
	for (int i = 0; i < CG_MAX_ENTRIES; i++)
		CHECK_INT(line("allow_exec = /bin/true"), 0);
	CHECK_INT(line("allow_exec = /bin/true"), -1);
	CHECK(strstr(err, "too many") != NULL);
}

TEST(relative_paths)
{
	cg_config_defaults(&cfg);
	cg_config_clear_lists(&cfg);
	snprintf(cfg.base_dir, sizeof(cfg.base_dir), "/opt/cg/config");
	CHECK_INT(line("allow_exec = ../build/imds_bench"), 0);
	CHECK_STR(cfg.allow_exec[0], "/opt/cg/config/../build/imds_bench");
	CHECK_INT(line("watch_file = /abs/file"), 0);
	CHECK_STR(cfg.watch_file[0], "/abs/file");
}

TEST(load_file)
{
	char path[] = "/tmp/cg_test_conf_XXXXXX";
	int fd = mkstemp(path);
	CHECK(fd >= 0);
	const char *text = "# test\nmode = enforce\nallow_exec = /usr/bin/aws\nwatch_file = rel/creds\n";
	CHECK_INT(write(fd, text, strlen(text)), (long long)strlen(text));
	close(fd);
	cg_config_defaults(&cfg);
	CHECK_INT(cg_config_load(&cfg, path, err, sizeof(err)), 0);
	CHECK_INT(cfg.enforce, 1);
	CHECK_INT(cfg.n_allow, 1);                 /* defaults replaced, not added to */
	CHECK_STR(cfg.watch_file[0], "/tmp/rel/creds");
	unlink(path);
	CHECK_INT(cg_config_load(&cfg, "/nonexistent/credguard.conf", err, sizeof(err)), -1);
	CHECK(strstr(err, "cannot open") != NULL);
}

TEST(load_file_reports_line)
{
	char path[] = "/tmp/cg_test_conf_XXXXXX";
	int fd = mkstemp(path);
	const char *text = "mode = monitor\n\n# ok\nbogus = 1\n";
	CHECK_INT(write(fd, text, strlen(text)), (long long)strlen(text));
	close(fd);
	CHECK_INT(cg_config_load(&cfg, path, err, sizeof(err)), -1);
	CHECK(strstr(err, "line 4") != NULL);
	unlink(path);
}

TEST(expand_home)
{
	const char *homes[] = { "/root", "/home/alice/", "/home/bob" };
	char out[8][CG_PATH_MAX];
	CHECK_INT(cg_expand_home("~/.aws/credentials", homes, 3, out, 8), 3);
	CHECK_STR(out[0], "/root/.aws/credentials");
	CHECK_STR(out[1], "/home/alice/.aws/credentials");   /* trailing slash removed */
	CHECK_STR(out[2], "/home/bob/.aws/credentials");
	CHECK_INT(cg_expand_home("/var/run/secrets/token", homes, 3, out, 8), 1);
	CHECK_STR(out[0], "/var/run/secrets/token");
	CHECK_INT(cg_expand_home("~/.aws/config", homes, 3, out, 2), 2);  /* respects max */
	CHECK_INT(cg_expand_home("~/.aws/config", homes, 0, out, 8), 0);
}

int main(void)
{
	RUN(defaults);
	RUN(comments_and_blanks);
	RUN(keys_and_whitespace);
	RUN(errors);
	RUN(too_many_entries);
	RUN(relative_paths);
	RUN(load_file);
	RUN(load_file_reports_line);
	RUN(expand_home);
	return REPORT("config");
}
