#define _GNU_SOURCE
#include "path_safety.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <linux/openat2.h>

int open_no_symlinks(const char *path, uint64_t flags) {
    if (!path || *path == '\0') {
        errno = EINVAL;
        return -1;
    }

    struct open_how how = {
        .flags = flags,
        .resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    };

    return (int)syscall(SYS_openat2, AT_FDCWD, path, &how, sizeof(how));
}

char *fd_to_canonical_path(int fd) {
    if (fd < 0) {
        errno = EBADF;
        return NULL;
    }

    char proc_path[64];
    snprintf(proc_path, sizeof(proc_path), "/proc/self/fd/%d", fd);

    char *canonical = realpath(proc_path, NULL);
    if (!canonical) {
        return NULL;
    }

    return canonical;
}
