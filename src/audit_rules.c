#define _GNU_SOURCE
#include "audit_rules.h"
#include "audit.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <poll.h>
#include <limits.h>
#include <libaudit.h>

#define CRED_FUSE_AUDIT_KEY "cred-fuse-bypass"

static struct audit_rule_data *build_base_rule(const char *source_dir) {
    struct audit_rule_data *rule = audit_rule_create_data();
    if (!rule) {
        return NULL;
    }

    if (audit_rule_syscallbyname_data(rule, "all") < 0) {
        audit_rule_free_data(rule);
        return NULL;
    }

    char dir_filter[PATH_MAX + 16];
    snprintf(dir_filter, sizeof(dir_filter), "dir=%s", source_dir);
    if (audit_rule_fieldpair_data(&rule, dir_filter, AUDIT_FILTER_EXIT) < 0) {
        audit_rule_free_data(rule);
        return NULL;
    }

    char perm_filter[] = "perm=rwa";
    if (audit_rule_fieldpair_data(&rule, perm_filter, AUDIT_FILTER_EXIT) < 0) {
        audit_rule_free_data(rule);
        return NULL;
    }

    char key_filter[128];
    snprintf(key_filter, sizeof(key_filter), "key=%s", CRED_FUSE_AUDIT_KEY);
    if (audit_rule_fieldpair_data(&rule, key_filter, AUDIT_FILTER_EXIT) < 0) {
        audit_rule_free_data(rule);
        return NULL;
    }

    return rule;
}

static void purge_stale_audit_rules(int fd, const char *source_dir) {
    if (fd < 0 || !source_dir) {
        return;
    }

    if (audit_request_rules_list_data(fd) <= 0) {
        return;
    }

    struct audit_rule_data *to_delete[64];
    size_t del_count = 0;
    size_t dir_len = strlen(source_dir);
    size_t key_len = strlen(CRED_FUSE_AUDIT_KEY);

    for (int iter = 0; iter < 4096; iter++) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        if (poll(&pfd, 1, 200) <= 0) {
            break;
        }

        struct audit_reply rep;
        int rc = audit_get_reply(fd, &rep, GET_REPLY_NONBLOCKING, 0);
        if (rc <= 0) {
            break;
        }

        if (rep.type == NLMSG_DONE || rep.type == NLMSG_ERROR) {
            break;
        }

        if (rep.type != AUDIT_LIST_RULES || !rep.ruledata) {
            continue;
        }

        const struct audit_rule_data *r = rep.ruledata;
        if ((r->flags & AUDIT_FILTER_MASK) != AUDIT_FILTER_EXIT) {
            continue;
        }

        int dir_matches = 0;
        int key_matches = 0;
        int has_pid = 0;
        uint32_t buf_off = 0;

        for (uint32_t i = 0; i < r->field_count && i < AUDIT_MAX_FIELDS; i++) {
            uint32_t ftype = r->fields[i] & ~AUDIT_OPERATORS;
            uint32_t fval = r->values[i];

            int is_str = (ftype == AUDIT_DIR || ftype == AUDIT_WATCH ||
                          ftype == AUDIT_FILTERKEY || ftype == AUDIT_EXE ||
                          (ftype >= AUDIT_SUBJ_USER && ftype <= AUDIT_SUBJ_CLR) ||
                          (ftype >= AUDIT_OBJ_USER && ftype <= AUDIT_OBJ_LEV_HIGH));
            if (is_str) {
                if (fval > r->buflen || buf_off > r->buflen - fval) {
                    break;
                }
                if (ftype == AUDIT_DIR && fval == dir_len &&
                    memcmp(r->buf + buf_off, source_dir, dir_len) == 0) {
                    dir_matches = 1;
                } else if (ftype == AUDIT_FILTERKEY && fval == key_len &&
                           memcmp(r->buf + buf_off, CRED_FUSE_AUDIT_KEY, key_len) == 0) {
                    key_matches = 1;
                }
                buf_off += fval;
            } else if (ftype == AUDIT_PID) {
                has_pid = 1;
            }
        }

        if (dir_matches && (key_matches || (r->action == AUDIT_NEVER && has_pid)) &&
            del_count < (sizeof(to_delete) / sizeof(to_delete[0]))) {
            size_t rule_sz = sizeof(*r) + r->buflen;
            struct audit_rule_data *copy = malloc(rule_sz);
            if (copy) {
                memcpy(copy, r, rule_sz);
                to_delete[del_count++] = copy;
            }
        }
    }

    for (size_t i = 0; i < del_count; i++) {
        (void)audit_delete_rule_data(fd, to_delete[i],
                                     to_delete[i]->flags & AUDIT_FILTER_MASK,
                                     to_delete[i]->action);
        free(to_delete[i]);
    }
}

int manage_audit_rules(const char *source_dir, pid_t daemon_pid, int add) {
    int fd = audit_get_fd();
    if (fd < 0) {
        return -1;
    }

    if (add) {
        purge_stale_audit_rules(fd, source_dir);
    }

    int rc_exclude = 0;
    int rc_watch = 0;

    struct audit_rule_data *rule_exclude = build_base_rule(source_dir);
    if (rule_exclude) {
        char pid_filter[64];
        snprintf(pid_filter, sizeof(pid_filter), "pid=%d", daemon_pid);

        if (audit_rule_fieldpair_data(&rule_exclude, pid_filter, AUDIT_FILTER_EXIT) == 0) {
            if (add) {
                rc_exclude = audit_add_rule_data(fd, rule_exclude, AUDIT_FILTER_EXIT, AUDIT_NEVER);
            } else {
                rc_exclude = audit_delete_rule_data(fd, rule_exclude, AUDIT_FILTER_EXIT, AUDIT_NEVER);
            }
        }
        audit_rule_free_data(rule_exclude);
    }

    struct audit_rule_data *rule_watch = build_base_rule(source_dir);
    if (rule_watch) {
        if (add) {
            rc_watch = audit_add_rule_data(fd, rule_watch, AUDIT_FILTER_EXIT, AUDIT_ALWAYS);
        } else {
            rc_watch = audit_delete_rule_data(fd, rule_watch, AUDIT_FILTER_EXIT, AUDIT_ALWAYS);
        }
        audit_rule_free_data(rule_watch);
    }

    return (rc_exclude > 0 && rc_watch > 0) ? 0 : -1;
}
