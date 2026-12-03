#define _GNU_SOURCE
#include "audit.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <time.h>
#include <syslog.h>
#include <pthread.h>
#include <limits.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <libaudit.h>
#include <stdbool.h>

#include <inttypes.h>

#define FAILURE_WINDOW_SEC 5

#ifndef MAX_SYSTEM_UID
#define MAX_SYSTEM_UID 1000
#endif

enum audit_err_idx {
    AUDIT_ERR_EACCES = 0,
    AUDIT_ERR_EPERM,
    AUDIT_ERR_EBADMSG,
    AUDIT_ERR_ESTALE,
    AUDIT_ERR_EKEYREJECTED,
    AUDIT_ERR_ENFILE,
    AUDIT_ERR_EPROTONOSUPPORT,
    AUDIT_ERR_EIO,
    AUDIT_ERR_OTHER,
    AUDIT_ERR_COUNT
};

static inline int err_to_idx(int err) {
    switch (err) {
        case EACCES:          return AUDIT_ERR_EACCES;
        case EPERM:           return AUDIT_ERR_EPERM;
        case EBADMSG:         return AUDIT_ERR_EBADMSG;
        case ESTALE:          return AUDIT_ERR_ESTALE;
        case EKEYREJECTED:    return AUDIT_ERR_EKEYREJECTED;
        case ENFILE:          return AUDIT_ERR_ENFILE;
        case EPROTONOSUPPORT: return AUDIT_ERR_EPROTONOSUPPORT;
        case EIO:             return AUDIT_ERR_EIO;
        default:              return AUDIT_ERR_OTHER;
    }
}

static inline int idx_to_err(int idx) {
    switch (idx) {
        case AUDIT_ERR_EACCES:          return EACCES;
        case AUDIT_ERR_EPERM:           return EPERM;
        case AUDIT_ERR_EBADMSG:         return EBADMSG;
        case AUDIT_ERR_ESTALE:          return ESTALE;
        case AUDIT_ERR_EKEYREJECTED:    return EKEYREJECTED;
        case AUDIT_ERR_ENFILE:          return ENFILE;
        case AUDIT_ERR_EPROTONOSUPPORT: return EPROTONOSUPPORT;
        case AUDIT_ERR_EIO:             return EIO;
        default:                        return EIO;
    }
}

struct failure_bucket {
    time_t window_start_sec;
    int64_t suppressed_count; /* -1 indicates inactive */
};

static int audit_fd = -1;
static pthread_mutex_t audit_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t audit_cond = PTHREAD_COND_INITIALIZER;
static pthread_t flush_thread;
static int flush_thread_running = 0;

static struct failure_bucket failure_buckets[MAX_SYSTEM_UID][AUDIT_ERR_COUNT] = {
    [0 ... MAX_SYSTEM_UID - 1] = {
        [0 ... AUDIT_ERR_COUNT - 1] = {
            .window_start_sec = 0,
            .suppressed_count = -1
        }
    }
};
static size_t active_bucket_count = 0;

static double success_tokens = 50.0;
static struct timespec success_last_time = {0, 0};
static unsigned int success_dropped_count = 0;

static inline int should_syslog_failure(int err, int fd) {
    return (err == EBADMSG || err == ESTALE || err == EKEYREJECTED ||
            err == ENFILE || err == EPROTONOSUPPORT || fd < 0);
}

static void emit_failure_summary_locked(uint32_t uid, int err, uint64_t count) {
    if (count == 0) {
        return;
    }

    char errno_str[256];
    char *err_msg = strerror_r(err, errno_str, sizeof(errno_str));

    char msg[1024];
    int ret = snprintf(msg, sizeof(msg),
                       "op=rate_limit uid=%u res=failed error=\"%s\" suppressed=%" PRIu64 " window=%ds",
                       uid, err_msg ? err_msg : "unknown error", count, FAILURE_WINDOW_SEC);
    if (ret >= (int)sizeof(msg)) {
        syslog(LOG_WARNING, "emit_failure_summary: message truncated");
    }

    if (audit_fd >= 0) {
        int rc = audit_log_user_message(audit_fd, AUDIT_TRUSTED_APP, msg, NULL, NULL, NULL, 0);
        if (rc < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            syslog(LOG_WARNING, "emit_failure_summary: audit_log_user_message failed: %s", strerror(errno));
        }
    }

    if (should_syslog_failure(err, audit_fd)) {
        syslog(LOG_WARNING, "cred-fuse: UID %u had %" PRIu64 " repeated failures (%s) suppressed in %d-second window",
               uid, count, err_msg ? err_msg : "unknown error", FAILURE_WINDOW_SEC);
    }
}

/**
 * Must be called with audit_lock held.
 * Flushes an expired bucket summary if needed.
 * Returns true if the bucket is active, false if inactive/idle.
 */
static bool bucket_flush_window(uint32_t uid, int idx, bool rearm) {
    struct failure_bucket *b = &failure_buckets[uid][idx];
    if (b->suppressed_count < 0) {
        return false;
    }

    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);

    if (now.tv_sec - b->window_start_sec >= FAILURE_WINDOW_SEC) {
        if (b->suppressed_count > 0) {
            emit_failure_summary_locked(uid, idx_to_err(idx), (uint64_t)b->suppressed_count);
            b->window_start_sec = now.tv_sec;
            b->suppressed_count = 0;
        } else if (!rearm) {
            /* Quiet window and not rearming: deactivate bucket */
            b->suppressed_count = -1;
            if (active_bucket_count > 0) {
                active_bucket_count--;
            }
            return false;
        } else {
            b->window_start_sec = now.tv_sec;
            b->suppressed_count = 0;
        }
    }

    return true;
}

static void *failure_flush_worker(void *arg) {
    (void)arg;
    pthread_mutex_lock(&audit_lock);
    while (flush_thread_running) {
        if (active_bucket_count == 0) {
            pthread_cond_wait(&audit_cond, &audit_lock);
            continue;
        }

        for (uint32_t u = 0; u < MAX_SYSTEM_UID && active_bucket_count > 0; u++) {
            for (int i = 0; i < AUDIT_ERR_COUNT; i++) {
                bucket_flush_window(u, i, false);
            }
        }

        if (active_bucket_count > 0 && flush_thread_running) {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_sec += 1;
            pthread_cond_timedwait(&audit_cond, &audit_lock, &ts);
        }
    }
    pthread_mutex_unlock(&audit_lock);
    return NULL;
}

static int audit_failure_should_log(uint32_t uid, int err) {
    if (uid >= MAX_SYSTEM_UID) {
        uid = MAX_SYSTEM_UID - 1;
    }
    int idx = err_to_idx(err);

    pthread_mutex_lock(&audit_lock);

    struct failure_bucket *b = &failure_buckets[uid][idx];

    if (bucket_flush_window(uid, idx, true)) {
        b->suppressed_count++;
        pthread_mutex_unlock(&audit_lock);
        return 0; /* Suppressed */
    }

    /* Inactive bucket: start new suppression window and log full message */
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    b->window_start_sec = now.tv_sec;
    b->suppressed_count = 0;
    active_bucket_count++;
    pthread_cond_signal(&audit_cond);

    pthread_mutex_unlock(&audit_lock);
    return 1; /* Log message */
}

int init_audit_system(void) {
    pthread_mutex_lock(&audit_lock);
    if (audit_fd >= 0) {
        pthread_mutex_unlock(&audit_lock);
        return 0;
    }

    audit_fd = audit_open();
    if (audit_fd < 0) {
        syslog(LOG_WARNING, "Warning: Failed to open kernel audit netlink socket: %s (errno: %d)",
               strerror(errno), errno);
    } else {
        struct timeval tv = {
            .tv_sec = 0,
            .tv_usec = 10000
        };
        if (setsockopt(audit_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0) {
            syslog(LOG_WARNING, "Warning: Failed to set SO_SNDTIMEO on audit socket: %s",
                   strerror(errno));
        }
    }

    if (!flush_thread_running) {
        flush_thread_running = 1;
        if (pthread_create(&flush_thread, NULL, failure_flush_worker, NULL) != 0) {
            syslog(LOG_WARNING, "Warning: Failed to create audit flush thread: %s", strerror(errno));
            flush_thread_running = 0;
        }
    }

    int ret = (audit_fd >= 0) ? 0 : -1;
    pthread_mutex_unlock(&audit_lock);
    return ret;
}

void shutdown_audit_system(void) {
    pthread_mutex_lock(&audit_lock);
    if (flush_thread_running) {
        flush_thread_running = 0;
        pthread_cond_broadcast(&audit_cond);
        pthread_mutex_unlock(&audit_lock);
        pthread_join(flush_thread, NULL);
        pthread_mutex_lock(&audit_lock);
    }

    if (active_bucket_count > 0) {
        for (uint32_t u = 0; u < MAX_SYSTEM_UID; u++) {
            for (int i = 0; i < AUDIT_ERR_COUNT; i++) {
                struct failure_bucket *b = &failure_buckets[u][i];
                if (b->suppressed_count >= 0) {
                    if (b->suppressed_count > 0) {
                        emit_failure_summary_locked(u, idx_to_err(i), (uint64_t)b->suppressed_count);
                    }
                    b->suppressed_count = -1;
                }
            }
        }
        active_bucket_count = 0;
    }

    if (audit_fd >= 0) {
        audit_close(audit_fd);
        audit_fd = -1;
    }
    pthread_mutex_unlock(&audit_lock);
}

int audit_is_active(void) {
    return audit_fd >= 0;
}

int audit_get_fd(void) {
    return audit_fd;
}

static int safe_audit_log_success(const char *msg) {
    if (!msg) {
        return -1;
    }

    pthread_mutex_lock(&audit_lock);
    if (audit_fd < 0) {
        pthread_mutex_unlock(&audit_lock);
        return -1;
    }

    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);

    if (success_last_time.tv_sec == 0 && success_last_time.tv_nsec == 0) {
        success_last_time = now;
    } else {
        double elapsed = (now.tv_sec - success_last_time.tv_sec) +
                         (now.tv_nsec - success_last_time.tv_nsec) / 1e9;
        if (elapsed > 0.0) {
            success_tokens += elapsed * 20.0; /* 20 tokens per second */
            if (success_tokens > 50.0) {
                success_tokens = 50.0;
            }
            success_last_time = now;
        }
    }

    if (success_tokens < 1.0) {
        success_dropped_count++;
        pthread_mutex_unlock(&audit_lock);
        return -1; /* Rate limited */
    }

    success_tokens -= 1.0;

    if (success_dropped_count > 0) {
        syslog(LOG_WARNING, "safe_audit_log: %u audit success events were dropped due to rate limiting", success_dropped_count);
        success_dropped_count = 0;
    }

    int rc = audit_log_user_message(audit_fd, AUDIT_TRUSTED_APP, msg, NULL, NULL, NULL, 1);
    int saved_errno = errno;
    pthread_mutex_unlock(&audit_lock);

    if (rc < 0 && saved_errno != EAGAIN && saved_errno != EWOULDBLOCK) {
        syslog(LOG_WARNING, "safe_audit_log: audit_log_user_message failed: %s", strerror(saved_errno));
    }
    return rc;
}

static void format_full_path(char *dst, size_t dst_sz,
                             const char *mountpoint, const char *path, const char *filename) {
    if (!dst || dst_sz == 0) {
        return;
    }

    size_t mlen = 0;
    if (mountpoint && strcmp(mountpoint, "/") != 0) {
        mlen = strlen(mountpoint);
        while (mlen > 0 && mountpoint[mlen - 1] == '/') {
            mlen--;
        }
    }

    const char *p = path ? path : "";
    while (*p == '/') {
        p++;
    }
    size_t plen = strlen(p);
    while (plen > 0 && p[plen - 1] == '/') {
        plen--;
    }

    const char *fn = filename ? filename : "";
    while (*fn == '/') {
        fn++;
    }
    size_t fnlen = strlen(fn);
    while (fnlen > 0 && fn[fnlen - 1] == '/') {
        fnlen--;
    }

    if (plen > 0 && fnlen > 0) {
        snprintf(dst, dst_sz, "%.*s/%.*s/%.*s", (int)mlen, mountpoint ? mountpoint : "", (int)plen, p, (int)fnlen, fn);
    } else if (plen > 0) {
        snprintf(dst, dst_sz, "%.*s/%.*s", (int)mlen, mountpoint ? mountpoint : "", (int)plen, p);
    } else if (fnlen > 0) {
        snprintf(dst, dst_sz, "%.*s/%.*s", (int)mlen, mountpoint ? mountpoint : "", (int)fnlen, fn);
    } else {
        if (mlen > 0) {
            snprintf(dst, dst_sz, "%.*s", (int)mlen, mountpoint);
        } else {
            snprintf(dst, dst_sz, "/");
        }
    }
}

void audit_log_open_success(const char *mountpoint, const char *path,
                            uint32_t uid, uint32_t gid, pid_t pid) {
    if (audit_fd < 0) {
        return;
    }

    char full_audit_path[PATH_MAX];
    format_full_path(full_audit_path, sizeof(full_audit_path), mountpoint, path, NULL);

    char *encoded_path = audit_encode_nv_string("path", full_audit_path, 0);

    char msg[1024];
    int ret = snprintf(msg, sizeof(msg),
                       "op=open %s uid=%u gid=%u pid=%d res=success",
                       encoded_path ? encoded_path : "path=?",
                       uid, gid, pid);
    free(encoded_path);
    if (ret >= (int)sizeof(msg)) {
        syslog(LOG_WARNING, "audit_log_open_success: audit message truncated");
    }

    safe_audit_log_success(msg);
}

void audit_log_auth_failure(const char *mountpoint, const char *path, const char *filename,
                            uint32_t uid, uint32_t gid, pid_t pid,
                            const char *op, int err) {
    if (err == 0 || err == ENOENT) {
        return;
    }

    if (!audit_failure_should_log(uid, err)) {
        return;
    }

    char full_audit_path[PATH_MAX];
    format_full_path(full_audit_path, sizeof(full_audit_path), mountpoint, path, filename);

    char *encoded_path = audit_encode_nv_string("path", full_audit_path, 0);

    char errno_str[256];
    char *err_msg = strerror_r(err, errno_str, sizeof(errno_str));

    char msg[1024];
    int ret = snprintf(msg, sizeof(msg),
                       "op=%s %s uid=%u gid=%u pid=%d res=failed error=\"%s\"",
                       op ? op : "unknown",
                       encoded_path ? encoded_path : "path=?",
                       uid, gid, pid,
                       err_msg ? err_msg : "unknown error");
    free(encoded_path);
    if (ret >= (int)sizeof(msg)) {
        syslog(LOG_WARNING, "audit_log_auth_failure: audit message truncated");
    }

    pthread_mutex_lock(&audit_lock);
    if (audit_fd >= 0) {
        int rc = audit_log_user_message(audit_fd, AUDIT_TRUSTED_APP, msg, NULL, NULL, NULL, 0);
        if (rc < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            syslog(LOG_WARNING, "audit_log_auth_failure: audit_log_user_message failed: %s", strerror(errno));
        }
    }
    pthread_mutex_unlock(&audit_lock);

    /* Syslog warning for integrity errors or when kernel audit is unavailable */
    if (should_syslog_failure(err, audit_fd)) {
        syslog(LOG_WARNING, "cred-fuse: %s on '%s' failed for uid=%u gid=%u pid=%d: %s (errno %d)",
               op ? op : "unknown", full_audit_path, uid, gid, pid,
               err_msg ? err_msg : "unknown", err);
    }
}
