// SPDX-License-Identifier: GPL-2.0
/* Kernel identity of a file (see fileid.h for why this is not just stat()). */
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <linux/fs.h>
#include "fileid.h"

int cg_parse_maps_dev(const char *line, unsigned long addr, unsigned int *major, unsigned int *minor)
{
	unsigned long start, end, off;
	char perms[8];
	if (sscanf(line, "%lx-%lx %7s %lx %x:%x", &start, &end, perms, &off, major, minor) != 6)
		return -1;
	return start == addr ? 0 : -1;
}

/* Map the file and look up the device /proc/self/maps reports for it. */
static int dev_from_maps(int fd, uint32_t *kdev)
{
	char line[512];
	int found = -1;
	void *p = mmap(NULL, 1, PROT_READ, MAP_PRIVATE, fd, 0);
	if (p == MAP_FAILED)
		return -1;
	FILE *f = fopen("/proc/self/maps", "r");
	if (f) {
		while (fgets(line, sizeof(line), f)) {
			unsigned int ma, mi;
			if (cg_parse_maps_dev(line, (unsigned long)p, &ma, &mi) == 0) {
				*kdev = cg_kdev(ma, mi);
				found = 0;
				break;
			}
		}
		fclose(f);
	}
	munmap(p, 1);
	return found;
}

int cg_kernel_file_id(const char *path, struct file_key *out, int with_gen)
{
	struct stat st;
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	if (fstat(fd, &st) < 0) {
		close(fd);
		return -1;
	}
	memset(out, 0, sizeof(*out));
	out->ino = st.st_ino;
	if (dev_from_maps(fd, &out->dev) < 0)
		out->dev = cg_kdev(major(st.st_dev), minor(st.st_dev));
	if (with_gen) {
		unsigned int gen = 0;
		out->gen = ioctl(fd, FS_IOC_GETVERSION, &gen) == 0 ? gen : GEN_ANY;
	}
	close(fd);
	return 0;
}
