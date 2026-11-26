/* Kernel identity of a file, as the BPF programs see it.
 *
 * The BPF side builds struct file_key from inode->i_ino, inode->i_sb->s_dev
 * and inode->i_generation. User space must produce exactly the same numbers
 * for the allowlist and watch list to match:
 *   - stat() gives st_dev in glibc's encoding, while the kernel uses
 *     (major << 20) | minor - and on btrfs st_dev is a per-subvolume number
 *     that differs from i_sb->s_dev altogether;
 *   - /proc/self/maps prints the kernel's own i_sb->s_dev for a mapped file.
 * So the file is mapped for a moment and its device is read back from
 * /proc/self/maps; stat() is only the fallback.
 */
#ifndef CG_FILEID_H
#define CG_FILEID_H

#include <stdint.h>
#include "credguard.h"

/* kernel dev_t from major/minor (include/linux/kdev_t.h: MKDEV) */
static inline uint32_t cg_kdev(unsigned int major, unsigned int minor)
{
	return (major << 20) | minor;
}

/* Parse a /proc/<pid>/maps line. If its start address is `addr`, store the
 * device's major/minor and return 0; otherwise return -1. */
int cg_parse_maps_dev(const char *line, unsigned long addr, unsigned int *major, unsigned int *minor);

/*
 * Fill out with the kernel identity of path (following symlinks).
 * with_gen: also read the inode generation (FS_IOC_GETVERSION); if the
 * filesystem cannot report it, gen is set to GEN_ANY. Without with_gen, gen = 0.
 * Returns 0 on success, -1 if the file cannot be opened.
 */
int cg_kernel_file_id(const char *path, struct file_key *out, int with_gen);

#endif /* CG_FILEID_H */
