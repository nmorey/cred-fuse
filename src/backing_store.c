#define _GNU_SOURCE
#define _DEFAULT_SOURCE

#include "backing_store.h"
#include "inode.h"
#include "envelope.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/xattr.h>
#include <linux/openat2.h>
#include <sys/syscall.h>
#include <syslog.h>
#include <limits.h>

static int bs_source_dir_fd = -1;
static size_t bs_max_file_size = 65536;

int backing_store_init(int source_dir_fd, size_t max_file_size) {
    if (source_dir_fd < 0 || max_file_size == 0) {
        return -EINVAL;
    }
    bs_source_dir_fd = source_dir_fd;
    bs_max_file_size = max_file_size;
    return 0;
}

void backing_store_cleanup(void) {
    bs_source_dir_fd = -1;
    bs_max_file_size = 65536;
}

int backing_store_is_valid_name(const char *name) {
    if (!name || *name == '\0') {
        return 0;
    }
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
        return 0;
    }
    for (int i = 0; name[i] != '\0'; i++) {
        char c = name[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-')) {
            return 0;
        }
    }
    return 1;
}

static int join_paths(char *dest, size_t size, const char *parent, const char *child) {
    int ret;

    if (!dest || !parent || !child || *child == '\0') {
        return -EINVAL;
    }
    if (strcmp(child, ".") == 0 || strcmp(child, "..") == 0 || strchr(child, '/') != NULL) {
        return -EINVAL;
    }

    while (*parent == '/' && *(parent + 1) == '\0') {
        // Parent is root "/"
        ret = snprintf(dest, size, "%s", child);
        if (ret < 0 || (size_t)ret >= size) {
            return -ENAMETOOLONG;
        }
        return 0;
    }

    size_t len = strlen(parent);
    while (len > 0 && parent[len - 1] == '/') {
        len--;
    }

    if (len == 0) {
        ret = snprintf(dest, size, "%s", child);
    } else {
        ret = snprintf(dest, size, "%.*s/%s", (int)len, parent, child);
    }

    if (ret < 0 || (size_t)ret >= size) {
        return -ENAMETOOLONG;
    }
    return 0;
}

static void sanitize_stat_mode(struct stat *st) {
    if (S_ISREG(st->st_mode)) {
        st->st_mode &= ~(S_IWUSR | S_IWGRP | S_IWOTH | S_IXUSR | S_IXGRP | S_IXOTH | S_ISUID | S_ISGID | S_ISVTX);
    } else {
        st->st_mode &= ~(S_IWUSR | S_IWGRP | S_IWOTH | S_ISUID | S_ISGID);
    }
}

/*
 * Internal helper to open and validate a path beneath bs_source_dir_fd.
 * On success, fills st_out (with st_size adjusted to Plaintext Size if regular file)
 * and returns the open file descriptor.
 *
 * Caller must close(fd) when done.
 */
static int bs_open_and_validate_path(const char *rel_path, struct stat *st_out) {
    if (!rel_path || !st_out || bs_source_dir_fd < 0) {
        return -EINVAL;
    }

    while (*rel_path == '/') {
        rel_path++;
    }
    const char *target = (*rel_path == '\0') ? "." : rel_path;

    struct open_how how = {
        .flags = O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC | O_NOCTTY,
        .resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV | RESOLVE_NO_MAGICLINKS,
    };

    int fd = (int)syscall(SYS_openat2, bs_source_dir_fd, target, &how, sizeof(how));
    if (fd < 0) {
        return (errno == EXDEV) ? -EACCES : -errno;
    }

    if (fstat(fd, st_out) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }

    if (!S_ISREG(st_out->st_mode) && !S_ISDIR(st_out->st_mode)) {
        close(fd);
        return -EACCES;
    }

    if (S_ISDIR(st_out->st_mode)) {
#ifdef CRED_FUSE_ENABLE_SWTPM
        if (st_out->st_uid != 0 && st_out->st_uid != geteuid()) {
            close(fd);
            return -EACCES;
        }
#else
        if (st_out->st_uid != 0) {
            close(fd);
            return -EACCES;
        }
#endif
        if ((st_out->st_mode & (S_IWGRP | S_IWOTH)) != 0) {
            close(fd);
            return -EACCES;
        }
    }

    // Reset O_NONBLOCK flag so subsequent I/O behaves normally
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0) {
        close(fd);
        return -errno;
    }
    if (fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) < 0) {
        close(fd);
        return -errno;
    }

    if (S_ISREG(st_out->st_mode)) {
        if (st_out->st_nlink > 1) {
            close(fd);
            return -EACCES;
        }

        if ((st_out->st_mode & (S_IWGRP | S_IWOTH)) != 0) {
            close(fd);
            return -EACCES;
        }

        ssize_t pt_size = envelope_inspect_file(fd, st_out->st_size, bs_max_file_size);
        if (pt_size < 0) {
            if (pt_size == -EPROTONOSUPPORT) {
                syslog(LOG_ERR, "Encountered unsupported CRED_ENV version in '%s'", rel_path ? rel_path : target);
            }
            close(fd);
            return -ENOENT;
        }

        st_out->st_size = (off_t)pt_size;
    }

    return fd;
}

int backing_store_stat_path(const char *rel_path, struct stat *st_out) {
    if (!rel_path || !st_out) {
        return -EINVAL;
    }

    int fd = bs_open_and_validate_path(rel_path, st_out);
    if (fd < 0) {
        return fd;
    }
    close(fd);

    sanitize_stat_mode(st_out);
    return 0;
}

int backing_store_stat_ino(fuse_ino_t ino, struct stat *st_out) {
    if (!st_out) {
        return -EINVAL;
    }

    char *rel_path = get_inode_path(ino);
    if (!rel_path) {
        return -errno;
    }

    int ret = backing_store_stat_path(rel_path, st_out);
    free(rel_path);

    if (ret == 0) {
        st_out->st_ino = ino;
    }
    return ret;
}

int backing_store_lookup(fuse_ino_t parent, const char *name, struct stat *st_out, fuse_ino_t *ino_out) {
    if (!name || !st_out || !ino_out) {
        return -EINVAL;
    }

    if (!backing_store_is_valid_name(name)) {
        return -ENOENT;
    }

    char *parent_path = get_inode_path(parent);
    if (!parent_path) {
        return -errno;
    }

    char rel_path[PATH_MAX];
    int path_err = join_paths(rel_path, sizeof(rel_path), parent_path, name);
    free(parent_path);
    if (path_err < 0) {
        return path_err;
    }

    struct stat st;
    int fd = bs_open_and_validate_path(rel_path, &st);
    if (fd < 0) {
        return fd;
    }
    close(fd);

    fuse_ino_t new_ino = add_inode(rel_path, 1);
    if (new_ino == 0) {
        return -errno;
    }
    set_inode_identity(new_ino, st.st_dev, st.st_ino);

    st.st_ino = new_ino;
    sanitize_stat_mode(&st);

    *st_out = st;
    *ino_out = new_ino;
    return 0;
}

int backing_store_read_envelope(fuse_ino_t ino,
                                uint8_t **buf_out,
                                size_t *len_out,
                                mode_t *mode_out,
                                size_t *plain_size_out,
                                char **path_out) {
    if (!buf_out || !len_out || !mode_out || !plain_size_out || !path_out) {
        return -EINVAL;
    }

    char *rel_path = get_inode_path(ino);
    if (!rel_path) {
        return -errno;
    }

    struct stat st;
    int fd = bs_open_and_validate_path(rel_path, &st);
    if (fd < 0) {
        free(rel_path);
        return fd;
    }

    if (!check_inode_identity(ino, st.st_dev, st.st_ino)) {
        close(fd);
        free(rel_path);
        return -ESTALE;
    }

    if (!S_ISREG(st.st_mode)) {
        close(fd);
        free(rel_path);
        return -EACCES;
    }

    // Query physical file size on disk
    struct stat raw_st;
    if (fstat(fd, &raw_st) != 0) {
        int err = -errno;
        close(fd);
        free(rel_path);
        return err;
    }

    off_t raw_size = raw_st.st_size;
    if (raw_size <= 0) {
        close(fd);
        free(rel_path);
        return (raw_size == 0) ? -ENODATA : -EIO;
    }

    size_t max_enc_size = bs_max_file_size + sizeof(struct cred_env_hdr) +
                          (CRED_ENV_MAX_RECIPIENTS * sizeof(struct cred_env_v3_recipient));
    if ((size_t)raw_size > max_enc_size) {
        close(fd);
        free(rel_path);
        return -EFBIG;
    }

    uint8_t *buf = malloc((size_t)raw_size);
    if (!buf) {
        close(fd);
        free(rel_path);
        return -ENOMEM;
    }

    size_t bytes_read = 0;
    while (bytes_read < (size_t)raw_size) {
        ssize_t r = pread(fd, buf + bytes_read, (size_t)raw_size - bytes_read, (off_t)bytes_read);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = -errno;
            free(buf);
            close(fd);
            free(rel_path);
            return err;
        }
        if (r == 0) {
            free(buf);
            close(fd);
            free(rel_path);
            return -EIO;
        }
        bytes_read += (size_t)r;
    }

    close(fd);

    *buf_out = buf;
    *len_out = bytes_read;
    *mode_out = raw_st.st_mode & 07777;
    *plain_size_out = (size_t)st.st_size; // st.st_size holds Plaintext Size from bs_open_and_validate_path
    *path_out = rel_path;
    return 0;
}

ssize_t backing_store_getxattr(fuse_ino_t ino, const char *name, void *buf, size_t size) {
    if (!name || strncmp(name, "security.", 9) != 0) {
        return -ENODATA;
    }

    char *rel_path = get_inode_path(ino);
    if (!rel_path) {
        return -errno;
    }

    struct stat st;
    int fd = bs_open_and_validate_path(rel_path, &st);
    free(rel_path);
    if (fd < 0) {
        return fd;
    }

    ssize_t res;
    if (size == 0) {
        res = fgetxattr(fd, name, NULL, 0);
    } else {
        res = fgetxattr(fd, name, buf, size);
    }
    int saved_errno = errno;
    close(fd);

    return (res < 0) ? -saved_errno : res;
}

int backing_store_list_dir(fuse_ino_t ino, off_t start_offset, backing_store_dir_cb cb, void *user_data) {
    if (!cb) {
        return -EINVAL;
    }

    char *rel_path = get_inode_path(ino);
    if (!rel_path) {
        return -errno;
    }

    struct stat st;
    int dir_fd = bs_open_and_validate_path(rel_path, &st);
    if (dir_fd < 0) {
        free(rel_path);
        return dir_fd;
    }

    if (!S_ISDIR(st.st_mode)) {
        close(dir_fd);
        free(rel_path);
        return -ENOTDIR;
    }

    DIR *dp = fdopendir(dir_fd);
    if (!dp) {
        int err = -errno;
        close(dir_fd);
        free(rel_path);
        return err;
    }

    if (start_offset <= 0) {
        struct stat dot_st;
        memset(&dot_st, 0, sizeof(dot_st));
        dot_st.st_ino = ino;
        dot_st.st_mode = S_IFDIR;
        if (cb(".", &dot_st, 1, user_data) != 0) {
            goto done;
        }
    }

    if (start_offset <= 1) {
        fuse_ino_t parent_ino = 1;
        const char *last_slash = strrchr(rel_path, '/');
        if (last_slash && last_slash > rel_path) {
            size_t parent_len = (size_t)(last_slash - rel_path);
            if (parent_len < PATH_MAX) {
                char parent_rel_path[PATH_MAX];
                memcpy(parent_rel_path, rel_path, parent_len);
                parent_rel_path[parent_len] = '\0';
                fuse_ino_t resolved = add_inode(parent_rel_path, 0);
                if (resolved != 0) {
                    parent_ino = resolved;
                }
            }
        }
        struct stat dotdot_st;
        memset(&dotdot_st, 0, sizeof(dotdot_st));
        dotdot_st.st_ino = parent_ino;
        dotdot_st.st_mode = S_IFDIR;
        if (cb("..", &dotdot_st, 2, user_data) != 0) {
            goto done;
        }
    }

    off_t cur_idx = 2;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
            continue;
        }

        off_t this_idx = cur_idx++;
        if (this_idx < start_offset) {
            continue;
        }

        if (!backing_store_is_valid_name(de->d_name)) {
            continue;
        }

        if (de->d_type == DT_LNK) {
            continue;
        }

        char entry_rel_path[PATH_MAX];
        if (join_paths(entry_rel_path, sizeof(entry_rel_path), rel_path, de->d_name) < 0) {
            continue;
        }

        struct stat tmp_st;
        memset(&tmp_st, 0, sizeof(tmp_st));
        if (de->d_type == DT_REG || de->d_type == DT_UNKNOWN) {
            int fd = bs_open_and_validate_path(entry_rel_path, &tmp_st);
            if (fd < 0) {
                continue;
            }
            close(fd);
        }

        fuse_ino_t entry_ino;
        switch (de->d_type) {
        case DT_REG:
        case DT_UNKNOWN:
        case DT_DIR:
            entry_ino = add_inode(entry_rel_path, 0);
            if (entry_ino && tmp_st.st_ino != 0) {
                set_inode_identity(entry_ino, tmp_st.st_dev, tmp_st.st_ino);
            }
            break;
        default:
            entry_ino = find_inode(entry_rel_path);
            break;
        }
        if (!entry_ino) {
            continue;
        }

        struct stat entry_st;
        memset(&entry_st, 0, sizeof(entry_st));
        entry_st.st_ino = entry_ino;
        if (de->d_type == DT_DIR) {
            entry_st.st_mode = S_IFDIR;
        } else if (de->d_type == DT_REG) {
            entry_st.st_mode = S_IFREG;
        } else if (de->d_type == DT_UNKNOWN) {
            entry_st.st_mode = S_ISDIR(tmp_st.st_mode) ? S_IFDIR : S_IFREG;
        }

        if (cb(de->d_name, &entry_st, this_idx + 1, user_data) != 0) {
            break;
        }
    }

done:
    closedir(dp);
    free(rel_path);
    return 0;
}
