/* Unit tests for src/fileid.c (kernel file identity) and src/json.c. */
#include <stdlib.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include "minitest.h"
#include "fileid.h"
#include "json.h"

TEST(kdev_encoding)
{
	/* kernel dev_t is (major << 20) | minor, unlike glibc's st_dev */
	CHECK_INT(cg_kdev(8, 2), (8 << 20) | 2);
	CHECK_INT(cg_kdev(259, 3), 271581187LL);
	CHECK_INT(cg_kdev(0, 42), 42);
}

TEST(maps_line_parsing)
{
	unsigned int ma = 0, mi = 0;
	const char *l = "7f12a000-7f12b000 r--p 00000000 103:02 1234567    /usr/bin/aws\n";
	CHECK_INT(cg_parse_maps_dev(l, 0x7f12a000UL, &ma, &mi), 0);
	CHECK_INT(ma, 0x103);         /* maps prints major:minor in hex */
	CHECK_INT(mi, 0x02);
	CHECK_INT(cg_parse_maps_dev(l, 0x1000UL, &ma, &mi), -1);     /* other mapping */
	CHECK_INT(cg_parse_maps_dev("garbage", 0, &ma, &mi), -1);
	const char *btrfs = "55d0c000-55d0d000 r--p 00000000 00:2a 99     /home/x\n";
	CHECK_INT(cg_parse_maps_dev(btrfs, 0x55d0c000UL, &ma, &mi), 0);
	CHECK_INT(ma, 0); CHECK_INT(mi, 0x2a);
}

TEST(file_id_of_real_file)
{
	char path[] = "/tmp/cg_test_fid_XXXXXX";
	int fd = mkstemp(path);
	CHECK(fd >= 0);
	CHECK_INT(write(fd, "x", 1), 1);
	close(fd);
	struct stat st;
	stat(path, &st);
	struct file_key k;
	CHECK_INT(cg_kernel_file_id(path, &k, 1), 0);
	CHECK_INT(k.ino, (long long)st.st_ino);
	CHECK(k.dev != 0 || major(st.st_dev) == 0);
	CHECK_INT(cg_kernel_file_id(path, &k, 0), 0);
	CHECK_INT(k.gen, 0);                       /* no generation requested */
	unlink(path);
	CHECK_INT(cg_kernel_file_id("/nonexistent/file", &k, 1), -1);
}

TEST(json_escaping)
{
	char out[64];
	json_escape("a\"b\\c", out, sizeof(out));
	CHECK_STR(out, "a\\\"b\\\\c");
	json_escape("line\nbreak\x01", out, sizeof(out));
	CHECK_STR(out, "line\\u000abreak\\u0001");
	json_escape("abcdefghij", out, 5);         /* cut off, still terminated */
	CHECK_STR(out, "abcd");
}

TEST(json_object)
{
	struct jbuf j;
	jb_begin(&j);
	jb_str(&j, "verdict", "ALERT");
	jb_num(&j, "pid", 42);
	jb_bool(&j, "trusted", 0);
	jb_end(&j);
	CHECK_STR(j.buf, "{\"verdict\":\"ALERT\",\"pid\":42,\"trusted\":false}\n");
}

int main(void)
{
	RUN(kdev_encoding);
	RUN(maps_line_parsing);
	RUN(file_id_of_real_file);
	RUN(json_escaping);
	RUN(json_object);
	return REPORT("fileid+json");
}
