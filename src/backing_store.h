#ifndef CRED_FUSE_BACKING_STORE_H
#define CRED_FUSE_BACKING_STORE_H

#define FUSE_USE_VERSION 312
#include <fuse3/fuse_lowlevel.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Initialize the Backing Store module with the root directory file descriptor
 * and maximum allowed credential file size.
 * Returns 0 on success, or negative errno on failure.
 */
int backing_store_init(int source_dir_fd, size_t max_file_size);

/*
 * Cleanup any cached state in the Backing Store module.
 */
void backing_store_cleanup(void);

/*
 * Check if a filename is valid and safe according to backing store naming rules.
 * Accepts only alphanumeric characters, '.', '_', and '-'.
 * Returns 1 if valid, 0 if invalid.
 */
int backing_store_is_valid_name(const char *name);

/*
 * Query sanitized virtual file attributes for a relative path beneath the backing store.
 * Opens beneath root via openat2, validates DAC rules, computes Plaintext Size
 * via Envelope Inspector, sanitizes st_mode (read-only), closes descriptor,
 * and fills st_out.
 * Returns 0 on success, or negative errno on failure.
 */
int backing_store_stat_path(const char *rel_path, struct stat *st_out);

/*
 * Query sanitized virtual file attributes for an existing inode.
 * Resolves inode to path, then performs attribute lookup and validation.
 * Returns 0 on success, or negative errno on failure.
 */
int backing_store_stat_ino(fuse_ino_t ino, struct stat *st_out);

/*
 * Lookup a child entry by name under a parent inode.
 * Validates child name, joins paths, validates backing file/directory beneath root,
 * allocates or references the FUSE inode, binds (st_dev, st_ino) identity,
 * and populates sanitized virtual attributes in st_out.
 *
 * Sets *ino_out to the allocated/resolved inode number.
 * Returns 0 on success, or negative errno on failure.
 */
int backing_store_lookup(fuse_ino_t parent, const char *name, struct stat *st_out, fuse_ino_t *ino_out);

/*
 * Read the authenticated encrypted envelope payload for an inode.
 * Resolves inode path, opens file beneath root, verifies backing identity (st_dev, st_ino),
 * reads raw envelope into a standard heap buffer (*buf_out), extracts file mode into *mode_out,
 * extracts expected plaintext size into *plain_size_out, and copies resolved path into *path_out.
 *
 * Closes backing file descriptor before returning.
 * Caller is responsible for free(*buf_out) and free(*path_out).
 * Returns 0 on success, or negative errno on failure.
 */
int backing_store_read_envelope(fuse_ino_t ino,
                                uint8_t **buf_out,
                                size_t *len_out,
                                mode_t *mode_out,
                                size_t *plain_size_out,
                                char **path_out);

/*
 * Read an extended attribute (fgetxattr) for an inode.
 * Only allows security.* attributes; rejects POSIX ACLs.
 * If size == 0, returns the required buffer size.
 * Returns bytes read on success, or negative errno on failure.
 */
ssize_t backing_store_getxattr(fuse_ino_t ino, const char *name, void *buf, size_t size);

/*
 * Directory entry callback for backing_store_list_dir.
 * Return 0 to continue iteration, or non-zero to stop early.
 */
typedef int (*backing_store_dir_cb)(const char *name, const struct stat *st, off_t next_off, void *user_data);

/*
 * Iterate directory entries beneath the given directory inode.
 * Opens directory beneath root, emits "." and "..", iterates child entries,
 * validates regular file children and populates their virtual stat,
 * and calls cb for each entry starting at `start_offset`.
 *
 * Returns 0 on completion, or negative errno on failure.
 */
int backing_store_list_dir(fuse_ino_t ino, off_t start_offset, backing_store_dir_cb cb, void *user_data);

#endif /* CRED_FUSE_BACKING_STORE_H */
