/*
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301  USA
 */

#define _DEFAULT_SOURCE
#define _GNU_SOURCE
#define FUSE_USE_VERSION 312

#include <fuse3/fuse_lowlevel.h>
#include <fuse3/fuse_common.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <dirent.h>
#include <sys/xattr.h>
#include <openssl/crypto.h>
#include <sys/prctl.h>
#include <linux/capability.h>
#include <sys/syscall.h>
#include <grp.h>
#include <pwd.h>
#include <linux/securebits.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/time.h>
#include <time.h>
#include <pthread.h>
#include <poll.h>
#include "audit.h"
#include <limits.h>
#include <syslog.h>
#include <sys/wait.h>
#include <signal.h>

#include "cred_opts.h"
#include "tpm.h"
#include "secure_mem.h"
#include "envelope.h"
#include "inode.h"
#include "backing_store.h"
#include "cred_session.h"
#include "sandbox.h"
#include "path_safety.h"
#include "mount_identity.h"

#ifndef CRED_FUSE_VERSION
#error "CRED_FUSE_VERSION must be defined"
#endif

#define MAX_ALLOWED_FILE_SIZE 65536
#define MAX_ALLOWED_OPEN_FILES 65536
#define TPM_SAFE_DEFAULT_MAX_THREADS 5
#define TPM_WARN_MAX_THREADS 10

struct cred_fuse_opts global_opts;

enum {
    KEY_RO,
    KEY_DEFAULT_PERMISSIONS,
    KEY_FORBIDDEN_MOUNT_OPT,
    KEY_ALLOWED_MOUNT_OPT,
    KEY_VERSION,
    KEY_HELP,
};

static int is_ro = 0;
static int has_default_permissions = 0;
static int nonopt_count = 0;
int mlockall_active = 0;

/* Mount identity captured after fuse_session_mount(); the supervisor uses it to
 * avoid path-based unmounting once /srv/credentials has been detached or
 * replaced by a newer mount. */
static struct mount_identity g_mount_identity;

static void print_usage(const char *prog) {
    printf("Usage: %s <source_dir> <mountpoint> -o tpm_handle=<hex>,tpm_pubkey=<path> [options]\n\n"
           "Mounts a read-only FUSE filesystem exposing decrypted TPM-bound credentials.\n\n"
           "Required arguments:\n"
           "  <source_dir>                 Encrypted backing store directory (owned by root, mode <= 0755)\n"
           "  <mountpoint>                 Target mount point\n"
           "  -o tpm_handle=<hex>          Persistent TPM 2.0 key handle (e.g. 0x81010002)\n"
           "  -o tpm_pubkey=<path>         Path to pinned ECC NIST P-256 public key (PEM or TSS2 TPM2B_PUBLIC)\n\n"
           "Required mount options:\n"
           "  -o ro                        Read-only filesystem mount\n"
           "  -o default_permissions       Enforce kernel DAC permissions authenticated in envelopes\n\n"
           "Optional mount options:\n"
           "  -o tcti=<spec>               TCTI config string (default: device:/dev/tpmrm0)\n"
           "  -o max_open_files=<N>        Max open credential files per UID (default: 1024, ceiling: 65536)\n"
           "  -o max_file_size=<bytes>     Max credential plaintext size in bytes (default/max: 65536)\n"
           "  -o max_threads=<N>           Max concurrent worker threads (default: 5, ceiling: 10)\n"
           "  -o allow_other               Allow non-root users (system daemons) to access credentials\n\n"
           "Standard options:\n"
           "  -h, --help                   Display this help message and exit\n"
           "  -V, --version                Display version information and exit\n",
           prog);
}

#define CRED_OPT(t, p) { t, offsetof(struct cred_fuse_opts, p), 1 }
static const struct fuse_opt cred_opts[] = {
    CRED_OPT("tpm_handle=%s", tpm_handle_str),
    CRED_OPT("tpm_pubkey=%s", tpm_pubkey),
    CRED_OPT("tcti=%s", tcti),
    { "max_open_files=%d", offsetof(struct cred_fuse_opts, max_open_files), 0 },
    { "max_file_size=%d", offsetof(struct cred_fuse_opts, max_file_size), 0 },
    { "max_threads=%d", offsetof(struct cred_fuse_opts, max_threads), 0 },
    FUSE_OPT_KEY("ro", KEY_RO),
    FUSE_OPT_KEY("default_permissions", KEY_DEFAULT_PERMISSIONS),
    FUSE_OPT_KEY("allow_other", KEY_ALLOWED_MOUNT_OPT),
    FUSE_OPT_KEY("nosuid", KEY_ALLOWED_MOUNT_OPT),
    FUSE_OPT_KEY("nodev", KEY_ALLOWED_MOUNT_OPT),
    FUSE_OPT_KEY("noexec", KEY_ALLOWED_MOUNT_OPT),
    FUSE_OPT_KEY("clone_fd", KEY_ALLOWED_MOUNT_OPT),
    FUSE_OPT_KEY("fsname=%s", KEY_ALLOWED_MOUNT_OPT),
    FUSE_OPT_KEY("subtype=%s", KEY_ALLOWED_MOUNT_OPT),
    FUSE_OPT_KEY("-f", KEY_ALLOWED_MOUNT_OPT),
    FUSE_OPT_KEY("--foreground", KEY_ALLOWED_MOUNT_OPT),
    FUSE_OPT_KEY("-s", KEY_ALLOWED_MOUNT_OPT),
    FUSE_OPT_KEY("--singlethread", KEY_ALLOWED_MOUNT_OPT),
    FUSE_OPT_KEY("rw", KEY_FORBIDDEN_MOUNT_OPT),
    FUSE_OPT_KEY("suid", KEY_FORBIDDEN_MOUNT_OPT),
    FUSE_OPT_KEY("dev", KEY_FORBIDDEN_MOUNT_OPT),
    FUSE_OPT_KEY("exec", KEY_FORBIDDEN_MOUNT_OPT),
    FUSE_OPT_KEY("-V", KEY_VERSION),
    FUSE_OPT_KEY("--version", KEY_VERSION),
    FUSE_OPT_KEY("-h", KEY_HELP),
    FUSE_OPT_KEY("--help", KEY_HELP),
#ifndef CRED_FUSE_INSECURE_TEST_BUILD
    FUSE_OPT_KEY("-d", KEY_FORBIDDEN_MOUNT_OPT),
    FUSE_OPT_KEY("debug", KEY_FORBIDDEN_MOUNT_OPT),
#else
    FUSE_OPT_KEY("-d", KEY_ALLOWED_MOUNT_OPT),
    FUSE_OPT_KEY("debug", KEY_ALLOWED_MOUNT_OPT),
#endif
    FUSE_OPT_END
};

static int opt_proc(void *data, const char *arg, int key, struct fuse_args *outargs) {
    (void)data;
    (void)outargs;

    if (key == KEY_FORBIDDEN_MOUNT_OPT) {
        fprintf(stderr, "Error: Mount option '%s' is forbidden.\n", arg);
        return -1;
    }

    if (key == KEY_VERSION) {
        printf("mount.cred-fuse %s\n", CRED_FUSE_VERSION);
        exit(0);
    }

    if (key == KEY_HELP) {
        print_usage("mount.cred-fuse");
        exit(0);
    }

    if (key == KEY_RO) {
        is_ro = 1;
        return 1; /* Keep 'ro' for FUSE mount logic */
    }

    if (key == KEY_DEFAULT_PERMISSIONS) {
        has_default_permissions = 1;
        return 1; /* Keep 'default_permissions' for FUSE mount logic */
    }

    if (key == KEY_ALLOWED_MOUNT_OPT) {
        return 1; /* Keep allowed options for libfuse */
    }

    if (key == FUSE_OPT_KEY_NONOPT) {
        nonopt_count++;
        if (nonopt_count == 1 && global_opts.source_dir == NULL) {
            global_opts.source_dir = strdup(arg);
            return 0; /* Consume the first non-option argument as source_dir */
        }
        if (nonopt_count == 2) {
            return 1; /* Keep the second non-option argument as mountpoint */
        }
        fprintf(stderr, "Error: Unexpected positional argument '%s'.\n", arg);
        return -1;
    }

    if (key == FUSE_OPT_KEY_OPT) {
        fprintf(stderr, "Error: Unknown or unsupported mount option '%s'.\n", arg);
        return -1;
    }

    return 1;
}

static inline int is_allowed_caller(fuse_req_t req) {
#ifndef CRED_FUSE_INSECURE_TEST_BUILD
    if (fuse_req_ctx(req)->uid >= MAX_SYSTEM_UID) {
        return 0;
    }
#else
    (void)req;
#endif
    return 1;
}

static void reply_err_and_audit(fuse_req_t req, int err, const char *op, fuse_ino_t ino, const char *filename) {
    if (err != 0 && err != ENOENT) {
        const struct fuse_ctx *ctx = fuse_req_ctx(req);
        char *path = NULL;

        if (ino > 1) {
            path = get_inode_path(ino);
        }

        audit_log_auth_failure(global_opts.mountpoint, path, filename,
                               ctx->uid, ctx->gid, ctx->pid, op, err);

        if (path) {
            free(path);
        }
    }

    fuse_reply_err(req, err);
}

static void cred_ll_forget(fuse_req_t req, fuse_ino_t ino, uint64_t nlookup) {
    (void)req;
    if (ino != 1) {
        inode_forget(ino, nlookup);
    }
    fuse_reply_none(req);
}

/* 1. LOOKUP: Translate a path component to an inode */
static void cred_ll_lookup(fuse_req_t req, fuse_ino_t parent, const char *name) {
    if (!is_allowed_caller(req)) {
        fuse_reply_err(req, EACCES);
        return;
    }

    struct fuse_entry_param e;
    memset(&e, 0, sizeof(e));

    int r = backing_store_lookup(parent, name, &e.attr, &e.ino);
    if (r < 0) {
        reply_err_and_audit(req, -r, "lookup", parent, name);
        return;
    }

    e.attr_timeout = 1.0;
    e.entry_timeout = 1.0;

    if (fuse_reply_entry(req, &e) < 0) {
        inode_forget(e.ino, 1);
    }
}

/* 2. GETATTR: Retrieve file or directory attributes */
static void cred_ll_getattr(fuse_req_t req, fuse_ino_t ino, struct fuse_file_info *fi) {
    (void)fi;
    if (!is_allowed_caller(req)) {
        fuse_reply_err(req, EACCES);
        return;
    }
    struct stat st;
    int r = backing_store_stat_ino(ino, &st);
    if (r < 0) {
        reply_err_and_audit(req, -r, "getattr", ino, NULL);
        return;
    }

    fuse_reply_attr(req, &st, 1.0);
}

/*
 * Design rationale: Plaintext is decrypted once on open() and retained in an
 * mlocked, non-dumpable buffer for the lifespan of the open file descriptor
 * (fi->fh) until release(). This provides transparent, zero-copy POSIX read()
 * performance without re-invoking slow TPM hardware on every read. Exposure
 * is bounded by per-UID max_open_files limits, mlockall (no swap), and
 * PR_SET_DUMPABLE=0 (no core dumps), with immediate OPENSSL_cleanse on close.
 */
/* 3. OPEN: Open a file safely */
static void cred_ll_open(fuse_req_t req, fuse_ino_t ino, struct fuse_file_info *fi) {
    if (!is_allowed_caller(req)) {
        fuse_reply_err(req, EACCES);
        return;
    }

    // Only allow read-only access and reject write/creation/truncation/append flags
    if ((fi->flags & O_ACCMODE) != O_RDONLY || 
        (fi->flags & (O_CREAT | O_TRUNC | O_APPEND)) != 0) {
        reply_err_and_audit(req, EACCES, "open", ino, NULL);
        return;
    }

    uint8_t *enc_data = NULL;
    size_t enc_len = 0;
    mode_t file_mode = 0;
    size_t plain_size = 0;
    char *path = NULL;

    int r = backing_store_read_envelope(ino, &enc_data, &enc_len, &file_mode, &plain_size, &path);
    if (r < 0) {
        reply_err_and_audit(req, -r, "open", ino, NULL);
        return;
    }

    fi->direct_io = 1;

    const struct fuse_ctx *ctx = fuse_req_ctx(req);
    cred_session_t session = NULL;
    r = cred_session_acquire(ctx->uid, enc_data, enc_len, path, file_mode, plain_size, &session);
    free(enc_data);

    if (r < 0) {
        free(path);
        reply_err_and_audit(req, -r, "open", ino, NULL);
        return;
    }

    fi->fh = cred_session_to_fh(session);

    if (audit_is_active()) {
        audit_log_open_success(global_opts.mountpoint, path,
                               ctx->uid, ctx->gid, ctx->pid);
    }

    free(path);
    if (fuse_reply_open(req, fi) < 0) {
        cred_session_release(session);
    }
}

/* 4. READ: Secure low-level zero-copy data reply directly from our mlocked buffer */
static void cred_ll_read(fuse_req_t req, fuse_ino_t ino __attribute__((unused)),
			 size_t size, off_t off, struct fuse_file_info *fi) {
    if (!is_allowed_caller(req)) {
        fuse_reply_err(req, EACCES);
        return;
    }

    cred_session_t session = cred_session_from_fh(fi->fh);
    if (!session) {
        reply_err_and_audit(req, EBADF, "read", ino, NULL);
        return;
    }

    const void *data = NULL;
    size_t len = 0;

    int r = cred_session_read(session, off, size, &data, &len);
    if (r < 0) {
        reply_err_and_audit(req, -r, "read", ino, NULL);
        return;
    }

    fuse_reply_buf(req, data, len);
}

/* 5. RELEASE: Secure cleanup and resource recycling */
static void cred_ll_release(fuse_req_t req, fuse_ino_t ino __attribute__((unused)),
			    struct fuse_file_info *fi) {
    cred_session_t session = cred_session_from_fh(fi->fh);
    if (session) {
        cred_session_release(session);
    }
    fuse_reply_err(req, 0);
}

/* 6. READDIR: Formats directory entries directly */
#define MAX_READDIR_BUF_SIZE 65536

struct cred_readdir_ctx {
    fuse_req_t req;
    char *buf;
    size_t size;
    size_t used;
};

static int cred_readdir_entry_cb(const char *name, const struct stat *st, off_t next_off, void *user_data) {
    struct cred_readdir_ctx *ctx = (struct cred_readdir_ctx *)user_data;
    size_t entry_size = fuse_add_direntry(ctx->req, NULL, 0, name, NULL, 0);
    if (ctx->used + entry_size > ctx->size) {
        return 1; // stop iteration (buffer full)
    }
    fuse_add_direntry(ctx->req, ctx->buf + ctx->used, ctx->size - ctx->used, name, st, next_off);
    ctx->used += entry_size;
    return 0; // continue
}

static void cred_ll_readdir(fuse_req_t req, fuse_ino_t ino, size_t size, off_t off, struct fuse_file_info *fi) {
    (void)fi;
    if (!is_allowed_caller(req)) {
        fuse_reply_err(req, EACCES);
        return;
    }
    if (off < 0) {
        reply_err_and_audit(req, EINVAL, "readdir", ino, NULL);
        return;
    }

    if (size == 0) {
        fuse_reply_buf(req, NULL, 0);
        return;
    }
    if (size > MAX_READDIR_BUF_SIZE) {
        size = MAX_READDIR_BUF_SIZE;
    }

    char *buf = malloc(size);
    if (!buf) {
        reply_err_and_audit(req, ENOMEM, "readdir", ino, NULL);
        return;
    }

    struct cred_readdir_ctx ctx = {
        .req = req,
        .buf = buf,
        .size = size,
        .used = 0,
    };

    int r = backing_store_list_dir(ino, off, cred_readdir_entry_cb, &ctx);
    if (r < 0) {
        free(buf);
        reply_err_and_audit(req, -r, "readdir", ino, NULL);
        return;
    }

    fuse_reply_buf(req, ctx.used > 0 ? buf : NULL, ctx.used);
    free(buf);
}

/* 8. GETXATTR: Forward LSM/SELinux extended attributes; reject unauthenticated POSIX ACLs */
static void cred_ll_getxattr(fuse_req_t req, fuse_ino_t ino, const char *name, size_t size) {
    if (!is_allowed_caller(req)) {
        fuse_reply_err(req, EACCES);
        return;
    }
    /*
     * Explicitly reject POSIX ACLs (system.posix_acl_access / system.posix_acl_default).
     * The cryptographic envelope binds only standard mode bits (07777) into AAD;
     * POSIX ACLs on backing files are unauthenticated and must not override DAC mode checks.
     * Only allow security.* namespace attributes (e.g. SELinux, SMACK).
     */
    if (!name || strncmp(name, "security.", 9) != 0) {
        fuse_reply_err(req, ENODATA);
        return;
    }

    if (size == 0) {
        ssize_t res = backing_store_getxattr(ino, name, NULL, 0);
        if (res < 0) {
            fuse_reply_err(req, (int)-res);
        } else {
            fuse_reply_xattr(req, (size_t)res);
        }
        return;
    }

    if (size > 65536) {
        fuse_reply_err(req, ERANGE);
        return;
    }

    char *buf = malloc(size);
    if (!buf) {
        fuse_reply_err(req, ENOMEM);
        return;
    }

    ssize_t res = backing_store_getxattr(ino, name, buf, size);
    if (res < 0) {
        free(buf);
        fuse_reply_err(req, (int)-res);
    } else {
        fuse_reply_buf(req, buf, (size_t)res);
        free(buf);
    }
}

static int set_process_caps(uint64_t eff_mask, uint64_t perm_mask) {
    struct __user_cap_header_struct hdr = {
        .version = _LINUX_CAPABILITY_VERSION_3,
        .pid = 0,
    };
    struct __user_cap_data_struct data[2];
    memset(data, 0, sizeof(data));

    data[0].effective = (uint32_t)(eff_mask & 0xFFFFFFFFULL);
    data[1].effective = (uint32_t)(eff_mask >> 32);
    data[0].permitted = (uint32_t)(perm_mask & 0xFFFFFFFFULL);
    data[1].permitted = (uint32_t)(perm_mask >> 32);
    data[0].inheritable = 0;
    data[1].inheritable = 0;

    return (int)syscall(SYS_capset, &hdr, data);
}

static int drop_privileges(void) {
#ifdef CRED_FUSE_ENABLE_SWTPM
    if (geteuid() != 0) {
        return 0;
    }
#endif

    const char *target_username = "cred-fuse";
    struct passwd *pw = getpwnam(target_username);
    if (pw == NULL) {
        target_username = "nobody";
        pw = getpwnam(target_username);
    }
    if (pw == NULL) {
        syslog(LOG_ERR, "Failed to resolve unprivileged user ('cred-fuse' or 'nobody'): %s", strerror(errno));
        return -1;
    }

    uid_t target_uid = pw->pw_uid;
    gid_t target_gid = pw->pw_gid;

    /* Ensure the daemon belongs to the 'tss' group if present so /dev/tpmrm*
     * (commonly 0660 root:tss or tss:tss) remains accessible without CAP_DAC_OVERRIDE. */
    struct group *tss_grp = getgrnam("tss");
    if (tss_grp != NULL) {
        gid_t gids[2];
        int num_gids = 0;
        gids[num_gids++] = tss_grp->gr_gid;
        if (target_gid != tss_grp->gr_gid) {
            gids[num_gids++] = target_gid;
        }
        if (setgroups(num_gids, gids) != 0) {
            syslog(LOG_ERR, "Failed to set supplementary groups (tss): %s", strerror(errno));
            return -1;
        }
    } else {
        if (setgroups(0, NULL) != 0) {
            syslog(LOG_WARNING, "Warning: Failed to clear supplementary groups: %s", strerror(errno));
        }
    }

    if (setresgid(target_gid, target_gid, target_gid) != 0) {
        syslog(LOG_ERR, "Failed to set process GID to %u: %s", target_gid, strerror(errno));
        return -1;
    }

    /* Retain capabilities across the transition to unprivileged UID */
    if (prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0) {
        syslog(LOG_ERR, "Failed to set PR_SET_KEEPCAPS: %s", strerror(errno));
        return -1;
    }

    if (setresuid(target_uid, target_uid, target_uid) != 0) {
        syslog(LOG_ERR, "Failed to drop process UID to %s (%u): %s", target_username, target_uid, strerror(errno));
        return -1;
    }

    /*
     * Design note on capabilities:
     * In the worker process, active event loop operations only require DAC_READ_SEARCH
     * and AUDIT_WRITE (mlockall was already completed, so CAP_IPC_LOCK is not needed).
     * Dropping to a non-root UID ensures UID 0 ownership privileges are revoked, preventing
     * write access to root-owned files. CAP_DAC_READ_SEARCH retains file read and directory
     * traverse permissions across all UIDs.
     * CAP_SYS_ADMIN and CAP_AUDIT_CONTROL are completely dropped from effective, permitted,
     * and bounding sets.
     * Shutdown cleanup (audit rules and unmounting) is handled by the isolated supervisor process.
     */
    /*
     * Post-setresuid, permitted capabilities are preserved via PR_SET_KEEPCAPS,
     * but the effective capability set is cleared by the kernel.
     * Temporarily raise CAP_DAC_READ_SEARCH, CAP_AUDIT_WRITE, and CAP_SETPCAP
     * to allow bounding set restriction and securebits locking.
     */
    uint64_t init_mask = (1ULL << CAP_DAC_READ_SEARCH) |
                         (1ULL << CAP_AUDIT_WRITE) |
                         (1ULL << CAP_SETPCAP);
    if (set_process_caps(init_mask, init_mask) != 0) {
        /* If CAP_SETPCAP was not in permitted set (e.g. stripped by container/systemd),
         * fall back to raising only operational capabilities */
        init_mask = (1ULL << CAP_DAC_READ_SEARCH) | (1ULL << CAP_AUDIT_WRITE);
        if (set_process_caps(init_mask, init_mask) != 0) {
            syslog(LOG_ERR, "Failed to set process capabilities: %s", strerror(errno));
            return -1;
        }
    }

    uint64_t final_mask = (1ULL << CAP_DAC_READ_SEARCH) |
                          (1ULL << CAP_AUDIT_WRITE);

    for (int cap = 0; cap <= CAP_LAST_CAP; cap++) {
        if (cap < 64 && (final_mask & (1ULL << cap))) {
            continue;
        }
        if (prctl(PR_CAPBSET_READ, cap, 0, 0, 0) <= 0) {
            continue;
        }
        if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) != 0) {
            syslog(LOG_WARNING, "Warning: Worker failed to drop capability %d from bounding set: %s", cap, strerror(errno));
            if (errno == EPERM) {
                break;
            }
        }
    }

#ifdef SECBIT_NOROOT
    if (prctl(PR_SET_SECUREBITS,
              SECBIT_NOROOT | SECBIT_NOROOT_LOCKED |
              SECBIT_NO_SETUID_FIXUP | SECBIT_NO_SETUID_FIXUP_LOCKED,
              0, 0, 0) != 0 && errno != EPERM) {
        syslog(LOG_WARNING, "Warning: Worker failed to set securebits: %s", strerror(errno));
    }
#endif

    /* Drop CAP_SETPCAP from permitted and effective sets, keeping only final operational caps */
    if (set_process_caps(final_mask, final_mask) != 0) {
        syslog(LOG_ERR, "Failed to set final worker process capabilities: %s", strerror(errno));
        return -1;
    }

    (void)prctl(PR_SET_KEEPCAPS, 0, 0, 0, 0);

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        syslog(LOG_ERR, "Failed to set PR_SET_NO_NEW_PRIVS: %s", strerror(errno));
        return -1;
    }

    (void)prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);

    return 0;
}

static pid_t g_supervisor_worker_pid = -1;

static void supervisor_sig_forward(int sig) {
    if (g_supervisor_worker_pid > 0) {
        kill(g_supervisor_worker_pid, sig);
    }
}

static void setup_supervisor_signals(pid_t worker_pid) {
    g_supervisor_worker_pid = worker_pid;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = supervisor_sig_forward;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;

    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
}

#if defined(CRED_FUSE_INSECURE_TEST_BUILD)
#warning "Compiling INSECURE test build with privilege and TPM checks bypassed"
#endif

int main(int argc, char *argv[]) {
#if defined(CRED_FUSE_INSECURE_TEST_BUILD)
    syslog(LOG_CRIT, "SECURITY WARNING: Running INSECURE test build (CRED_FUSE_INSECURE_TEST_BUILD) - NOT FOR PRODUCTION!");
    fprintf(stderr, "SECURITY WARNING: Running INSECURE test build (CRED_FUSE_INSECURE_TEST_BUILD) - NOT FOR PRODUCTION!\n");
#endif
    struct fuse_args args = FUSE_ARGS_INIT(argc, argv);
    struct fuse_session *se = NULL;
    struct fuse_cmdline_opts opts;
    struct fuse_loop_config *config = NULL;
    int ret = -1;

    memset(&opts, 0, sizeof(opts));

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-V") == 0 || strcmp(argv[i], "--version") == 0) {
            printf("mount.cred-fuse %s\n", CRED_FUSE_VERSION);
            return 0;
        }
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        }
    }

#ifndef CRED_FUSE_ENABLE_SWTPM
    if (geteuid() != 0) {
        fprintf(stderr, "Error: mount.cred-fuse must be run as root.\n");
        return 1;
    }
#endif

    // Clear environment completely to prevent library or loader hijacking
    sanitize_process_env();

    // Disable core dumps
    if (prctl(PR_SET_DUMPABLE, 0) != 0) {
        perror("Failed to disable core dumps (prctl)");
        return 1;
    }

    struct rlimit rlim = {0, 0};
    if (setrlimit(RLIMIT_CORE, &rlim) != 0) {
        perror("Failed to set core limit (setrlimit)");
        return 1;
    }

    memset(&global_opts, 0, sizeof(global_opts));
    global_opts.source_dir_fd = -1;
    global_opts.max_open_files = 1024;
    global_opts.max_file_size = MAX_ALLOWED_FILE_SIZE;
    global_opts.max_threads = -1;

    if (fuse_opt_parse(&args, &global_opts, cred_opts, opt_proc) == -1) {
        return 1;
    }

    if (!global_opts.source_dir || !global_opts.tpm_handle_str || !global_opts.tpm_pubkey) {
        fprintf(stderr, "Error: Missing required arguments:\n"
                        "  <source_dir>\n  -o tpm_handle=<hex>\n  -o tpm_pubkey=<path>\n\n");
        print_usage(argv[0]);
        ret = 1;
        goto err_early;
    }

    global_opts.source_dir_fd = open_no_symlinks(global_opts.source_dir,
                                                 O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (global_opts.source_dir_fd < 0) {
        if (errno == ELOOP) {
            fprintf(stderr, "Error: source_dir '%s' must not contain any symbolic links.\n",
                    global_opts.source_dir);
        } else {
            perror("Failed to open source_dir");
        }
        ret = 1;
        goto err_early;
    }

    struct stat sd_st;
    if (fstat(global_opts.source_dir_fd, &sd_st) != 0) {
        perror("Failed to stat source_dir");
        ret = 1;
        goto err_early;
    }
#ifdef CRED_FUSE_ENABLE_SWTPM
    if (sd_st.st_uid != 0 && sd_st.st_uid != geteuid()) {
#else
    if (sd_st.st_uid != 0) {
#endif
        fprintf(stderr, "Error: source_dir must be owned by root.\n");
        ret = 1;
        goto err_early;
    }

    if ((sd_st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        fprintf(stderr, "Error: source_dir must not be group- or world-writable.\n");
        ret = 1;
        goto err_early;
    }

    char *abs_source_dir = fd_to_canonical_path(global_opts.source_dir_fd);
    if (!abs_source_dir) {
        perror("Failed to resolve canonical path of source_dir");
        ret = 1;
        goto err_early;
    }
    if (strcmp(abs_source_dir, "/") == 0) {
        fprintf(stderr, "Error: Root directory '/' is not allowed as source_dir.\n");
        free(abs_source_dir);
        ret = 1;
        goto err_early;
    }
    free(global_opts.source_dir);
    global_opts.source_dir = abs_source_dir;
    global_opts.source_dir_len = strlen(abs_source_dir);

    if (!is_ro) {
        fprintf(stderr, "Error: Must be mounted with the 'ro' (read-only) option.\n");
        ret = 1;
        goto err_early;
    }

    if (!has_default_permissions) {
        fprintf(stderr, "Error: Must be mounted with the 'default_permissions' option.\n");
        ret = 1;
        goto err_early;
    }

    char *endptr;
    errno = 0;
    unsigned long handle = strtoul(global_opts.tpm_handle_str, &endptr, 16);
    if (errno != 0 || *endptr != '\0' || handle > 0xFFFFFFFF || (handle & 0xFF000000) != 0x81000000) {
        fprintf(stderr, "Invalid tpm_handle. Must be a valid persistent TPM handle (e.g., 0x81xxxxxx).\n");
        ret = 1;
        goto err_early;
    }
    global_opts.tpm_handle = (uint32_t)handle;

    if (global_opts.max_file_size <= 0 || global_opts.max_file_size > MAX_ALLOWED_FILE_SIZE) {
        fprintf(stderr, "Invalid max_file_size. Must be between 1 byte and %d bytes.\n", MAX_ALLOWED_FILE_SIZE);
        ret = 1;
        goto err_early;
    }

    if (global_opts.max_open_files <= 0 || global_opts.max_open_files > MAX_ALLOWED_OPEN_FILES) {
        fprintf(stderr, "Invalid max_open_files. Must be between 1 and %d.\n", MAX_ALLOWED_OPEN_FILES);
        ret = 1;
        goto err_early;
    }

    if (backing_store_init(global_opts.source_dir_fd, (size_t)global_opts.max_file_size) != 0) {
        fprintf(stderr, "Failed to initialize backing store\n");
        ret = 1;
        goto err_early;
    }

    if (cred_session_mgr_init(global_opts.max_open_files) != 0) {
        fprintf(stderr, "Failed to initialize credential session manager\n");
        ret = 1;
        goto err_early;
    }

    if (!global_opts.tcti) {
        global_opts.tcti = strdup("device:/dev/tpmrm0");
        if (!global_opts.tcti) {
            fprintf(stderr, "Out of memory allocating default TCTI\n");
            ret = 1;
            goto err_early;
        }
    }

    if (!validate_tcti(global_opts.tcti)) {
#ifdef CRED_FUSE_ENABLE_SWTPM
        fprintf(stderr, "Invalid tcti option. Supported schemes: device:/dev/tpmrm* or swtpm:path=/...\n");
#else
        fprintf(stderr, "Invalid tcti option. Supported scheme: device:/dev/tpmrm*\n");
#endif
        ret = 1;
        goto err_early;
    }

    if (tpm_init(global_opts.tcti, global_opts.tpm_handle, global_opts.tpm_pubkey) != 0) {
        fprintf(stderr, "Failed to initialize TPM subsystem\n");
        ret = 1;
        goto err_early;
    }

    if (tpm_check_health() != 0) {
        ret = 1;
        goto err_early;
    }

    /* Parse mounting options and extract mountpoint */
    if (fuse_parse_cmdline(&args, &opts) != 0) {
        ret = 1;
        goto err_early;
    }

    /*
     * Bound default worker threads to prevent overwhelming the TPM resource
     * manager (/dev/tpmrm0) with concurrent cryptographic sessions during
     * parallel I/O bursts. Warn if explicitly configured above 10.
     */
    if (global_opts.max_threads > 0) {
        opts.max_threads = (unsigned int)global_opts.max_threads;
    } else {
        opts.max_threads = TPM_SAFE_DEFAULT_MAX_THREADS;
    }
    if (opts.max_threads > TPM_WARN_MAX_THREADS) {
        syslog(LOG_WARNING,
               "Warning: max_threads (%u) exceeds %d; concurrent requests may exhaust TPM hardware sessions or overload /dev/tpmrm0",
               opts.max_threads, TPM_WARN_MAX_THREADS);
    }

    if (opts.mountpoint == NULL) {
        fprintf(stderr, "Error: No mountpoint specified.\n");
        ret = 1;
        goto err_opts;
    }

    global_opts.mountpoint = realpath(opts.mountpoint, NULL);
    if (!global_opts.mountpoint) {
        perror("Failed to resolve absolute path of mountpoint");
        ret = 1;
        goto err_opts;
    }

    if (fuse_opt_add_arg(&args, "-oro,default_permissions,nosuid,nodev,noexec") != 0) {
        fprintf(stderr, "Error: Failed to enforce mount hardening flags.\n");
        ret = 1;
        goto err_opts;
    }

    static const struct fuse_lowlevel_ops cred_ll_oper = {
        .lookup   = cred_ll_lookup,
        .getattr  = cred_ll_getattr,
        .getxattr = cred_ll_getxattr,
        .open     = cred_ll_open,
        .read     = cred_ll_read,
        .readdir  = cred_ll_readdir,
        .release  = cred_ll_release,
        .forget   = cred_ll_forget,
    };

    se = fuse_session_new(&args, &cred_ll_oper, sizeof(cred_ll_oper), NULL);
    if (se == NULL) {
        ret = 1;
        goto err_opts;
    }

    if (fuse_set_signal_handlers(se) != 0) {
        ret = 1;
        goto err_session;
    }

    if (fuse_session_mount(se, opts.mountpoint) != 0) {
        ret = 1;
        goto err_signal;
    }

    /*
     * Record the mounted FUSE root's identity from /proc/self/mountinfo.
     * fuse_session_unmount() unmounts by pathname; if a consumer keeps a bind
     * mount from this FUSE instance alive across a lazy unmount/restart, a
     * later path lookup may refer to a newer mount. The supervisor must not
     * unmount that newer mount.
     */
    (void)mount_identity_capture(global_opts.mountpoint, &g_mount_identity);

    /* Handle standard daemonization background fork */
    fuse_daemonize(opts.foreground);
    openlog("mount.cred-fuse", LOG_PID | (opts.foreground ? LOG_PERROR : 0), LOG_DAEMON);

    sigset_t sig_mask, old_sig_mask;
    sigemptyset(&sig_mask);
    sigaddset(&sig_mask, SIGTERM);
    sigaddset(&sig_mask, SIGINT);
    sigaddset(&sig_mask, SIGHUP);
    pthread_sigmask(SIG_BLOCK, &sig_mask, &old_sig_mask);

    pid_t supervisor_pid = getpid();
    pid_t worker_pid = fork();
    if (worker_pid < 0) {
        pthread_sigmask(SIG_SETMASK, &old_sig_mask, NULL);
        syslog(LOG_ERR, "Failed to fork supervisor/worker: %s", strerror(errno));
        ret = 1;
        goto err_unmount;
    }

    if (worker_pid > 0) {
        setup_supervisor_signals(worker_pid);
        pthread_sigmask(SIG_SETMASK, &old_sig_mask, NULL);

        /*
         * ==========================================
         * SUPERVISOR PROCESS (Parent)
         * ==========================================
         * The supervisor remains dormant outside the FUSE request loop.
         * It handles no filesystem I/O, caches no secrets, and holds zero keys.
         * Its sole responsibility is forwarding termination signals to the worker,
         * waiting for worker exit, cleaning up kernel audit rules, and unmounting.
         */
#ifdef CRED_FUSE_ENABLE_SWTPM
        if (geteuid() == 0)
#endif
        {
            if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
                syslog(LOG_WARNING, "Warning: Supervisor failed to set PR_SET_NO_NEW_PRIVS: %s", strerror(errno));
            }
            (void)prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);

            uint64_t sup_mask = (1ULL << CAP_SYS_ADMIN) | (1ULL << CAP_AUDIT_CONTROL);
            for (int cap = 0; cap <= CAP_LAST_CAP; cap++) {
                if (cap < 64 && (sup_mask & (1ULL << cap))) {
                    continue;
                }
                if (prctl(PR_CAPBSET_READ, cap, 0, 0, 0) <= 0) {
                    continue;
                }
                if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) != 0) {
                    syslog(LOG_WARNING, "Warning: Supervisor failed to drop cap %d: %s", cap, strerror(errno));
                    if (errno == EPERM) {
                        break;
                    }
                }
            }
            (void)set_process_caps(sup_mask, sup_mask);
            (void)prctl(PR_SET_DUMPABLE, 0);
        }

        /* Initialize dedicated audit connection in supervisor for kernel rule management */
        int audit_rules_installed = 0;
        init_audit_system();
        if (audit_is_active()) {
            if (manage_audit_rules(global_opts.source_dir, worker_pid, 1) == 0) {
                audit_rules_installed = 1;
            } else {
                syslog(LOG_WARNING, "Warning: Failed to install kernel audit watch rules for %s (%s); relying on daemon syslog",
                       global_opts.source_dir, strerror(errno));
            }
        } else {
            syslog(LOG_NOTICE, "Kernel audit subsystem unavailable; store file watches not installed, relying on daemon syslog");
        }

        int status = 0;
        while (waitpid(worker_pid, &status, 0) < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        if (audit_is_active()) {
            if (audit_rules_installed) {
                manage_audit_rules(global_opts.source_dir, worker_pid, 0);
            }
            shutdown_audit_system();
        }

        if (mount_identity_matches(global_opts.mountpoint, &g_mount_identity)) {
            fuse_session_unmount(se);
        } else {
            syslog(LOG_WARNING,
                   "Mountpoint %s no longer refers to this FUSE instance; leaving the current mount untouched",
                   global_opts.mountpoint);
        }
        fuse_remove_signal_handlers(se);
        fuse_session_destroy(se);
        closelog();

        free(opts.mountpoint);
        cred_session_mgr_cleanup();
        backing_store_cleanup();
        if (global_opts.source_dir_fd >= 0) {
            close(global_opts.source_dir_fd);
        }
        free(global_opts.mountpoint);
        free(global_opts.source_dir);
        free(global_opts.tpm_handle_str);
        free(global_opts.tpm_pubkey);
        free(global_opts.tcti);
        fuse_opt_free_args(&args);

        if (WIFEXITED(status)) {
            return WEXITSTATUS(status);
        }
        if (WIFSIGNALED(status)) {
            return 128 + WTERMSIG(status);
        }
        return 0;
    }

    /*
     * ==========================================
     * WORKER PROCESS (Child)
     * ==========================================
     */
    pthread_sigmask(SIG_SETMASK, &old_sig_mask, NULL);
    (void)prctl(PR_SET_PDEATHSIG, SIGTERM, 0, 0, 0);
    if (getppid() != supervisor_pid) {
        _exit(1);
    }

    /* Initialize worker's dedicated audit connection for user event logging */
    init_audit_system();

    struct rlimit memlock_rlim = { RLIM_INFINITY, RLIM_INFINITY };
    if (setrlimit(RLIMIT_MEMLOCK, &memlock_rlim) != 0) {
        if (getrlimit(RLIMIT_MEMLOCK, &memlock_rlim) == 0 &&
            memlock_rlim.rlim_cur < memlock_rlim.rlim_max) {
            memlock_rlim.rlim_cur = memlock_rlim.rlim_max;
            (void)setrlimit(RLIMIT_MEMLOCK, &memlock_rlim);
        }
    }

    /* Lock all current and future memory to prevent swapping secrets (post-fork daemon context).
     * NOTE: It is structurally safe that mlockall_active is initialized post-daemonize:
     * No secure allocations via malloc_mlock/free_munlock are active prior to the event loop.
     * Non-secret allocations like inode paths are freed via standard free(), never free_munlock. */
    if (mlockall(MCL_CURRENT | MCL_FUTURE) == 0) {
        mlockall_active = 1;
    } else {
        mlockall_active = 0;
#ifdef CRED_FUSE_INSECURE_TEST_BUILD
        syslog(LOG_WARNING, "Warning: Failed to lock memory in daemon (mlockall: %s). Falling back to individual mlock calls.",
               strerror(errno));
#else
        syslog(LOG_ERR, "Fatal: Failed to lock memory in daemon (mlockall: %s). Refusing to run with unlocked memory (verify CAP_IPC_LOCK or LimitMEMLOCK=infinity).",
               strerror(errno));
        cleanup_inodes();
        tpm_cleanup();
        shutdown_audit_system();
        closelog();
        _exit(1);
#endif
    }

    if (drop_privileges() != 0) {
        syslog(LOG_ERR, "Worker failed to drop privileges, terminating.");
        cleanup_inodes();
        tpm_cleanup();
        shutdown_audit_system();
        closelog();
        _exit(1);
    }

    if (sandbox_worker_apply() != 0) {
        syslog(LOG_ERR, "Worker failed to apply security sandbox, terminating.");
        cleanup_inodes();
        tpm_cleanup();
        shutdown_audit_system();
        closelog();
        _exit(1);
    }

    (void)prctl(PR_SET_DUMPABLE, 0);

    atexit(cleanup_inodes);
    atexit(tpm_cleanup);

    /* Run standard event loop */
    if (opts.singlethread) {
        ret = fuse_session_loop(se);
    } else {
        config = fuse_loop_cfg_create();
        if (config == NULL) {
            cleanup_inodes();
            tpm_cleanup();
            shutdown_audit_system();
            closelog();
            _exit(1);
        }
        fuse_loop_cfg_set_clone_fd(config, opts.clone_fd);
        fuse_loop_cfg_set_max_threads(config, opts.max_threads);
        ret = fuse_session_loop_mt(se, config);
        fuse_loop_cfg_destroy(config);
    }

    cleanup_inodes();
    tpm_cleanup();
    shutdown_audit_system();
    closelog();
    _exit(ret);

err_unmount:
    if (audit_is_active()) {
        manage_audit_rules(global_opts.source_dir, getpid(), 0);
        shutdown_audit_system();
    }
    closelog();
    fuse_session_unmount(se);
err_signal:
    fuse_remove_signal_handlers(se);
err_session:
    fuse_session_destroy(se);
err_opts:
    free(opts.mountpoint);
err_early:
    tpm_cleanup();
    cred_session_mgr_cleanup();
    backing_store_cleanup();
    if (global_opts.source_dir_fd >= 0) {
        close(global_opts.source_dir_fd);
    }
    free(global_opts.mountpoint);
    free(global_opts.source_dir);
    free(global_opts.tpm_handle_str);
    free(global_opts.tpm_pubkey);
    free(global_opts.tcti);
    fuse_opt_free_args(&args);

    return ret;
}
