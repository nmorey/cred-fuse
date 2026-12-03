#define _GNU_SOURCE
#include "sandbox.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <syslog.h>
#include <sys/prctl.h>
#include <linux/prctl.h>
#include <seccomp.h>

static int apply_seccomp_filter(void) {
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_ALLOW);
    if (!ctx) {
        syslog(LOG_ERR, "Failed to initialize seccomp context");
        return -1;
    }

    int blocked_syscalls[] = {
        SCMP_SYS(open_by_handle_at),
        SCMP_SYS(name_to_handle_at),
        SCMP_SYS(ptrace),
        SCMP_SYS(setns),
        SCMP_SYS(unshare),
        SCMP_SYS(mount),
        SCMP_SYS(umount2),
        SCMP_SYS(pivot_root),
        SCMP_SYS(move_mount),
        SCMP_SYS(open_tree),
    };

    for (size_t i = 0; i < sizeof(blocked_syscalls) / sizeof(blocked_syscalls[0]); i++) {
        int rc = seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EPERM), blocked_syscalls[i], 0);
        if (rc < 0 && rc != -EDOM) {
            syslog(LOG_WARNING, "Warning: Failed to add seccomp rule for syscall %d: %s",
                   blocked_syscalls[i], strerror(-rc));
        }
    }

    if (seccomp_load(ctx) != 0) {
        syslog(LOG_ERR, "Failed to load worker seccomp filter: %s", strerror(errno));
        seccomp_release(ctx);
        return -1;
    }

    seccomp_release(ctx);
    return 0;
}

static void apply_memory_protections(void) {
#ifdef PR_SET_MDWE
    /* Memory-Deny-Write-Execute: prevent pages from becoming writable and executable */
    if (prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN, 0, 0, 0) != 0 && errno != EINVAL && errno != EPERM) {
        syslog(LOG_WARNING, "Warning: Failed to set PR_SET_MDWE: %s", strerror(errno));
    }
#endif
}

int sandbox_worker_apply(void) {
    if (apply_seccomp_filter() != 0) {
        return -1;
    }

    apply_memory_protections();
    return 0;
}
