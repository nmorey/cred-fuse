#ifndef CRED_FUSE_PATH_SAFETY_H
#define CRED_FUSE_PATH_SAFETY_H

#include <stdint.h>

/*
 * Safely opens a path using openat2 with RESOLVE_NO_SYMLINKS and
 * RESOLVE_NO_MAGICLINKS, guaranteeing that no component (parent or leaf)
 * is a symbolic link.
 * Returns the open file descriptor or -1 (with errno set).
 */
int open_no_symlinks(const char *path, uint64_t flags);

/*
 * Derives the canonical path of an open file descriptor via /proc/self/fd/<fd>.
 * Returns a dynamically allocated string (caller must free), or NULL on error.
 */
char *fd_to_canonical_path(int fd);

#endif /* CRED_FUSE_PATH_SAFETY_H */
