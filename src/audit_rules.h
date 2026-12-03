#ifndef CRED_FUSE_AUDIT_RULES_H
#define CRED_FUSE_AUDIT_RULES_H

#include <sys/types.h>
#include <unistd.h>

/*
 * Kernel audit rule management for the encrypted source directory
 */
int manage_audit_rules(const char *source_dir, pid_t daemon_pid, int add);

#endif /* CRED_FUSE_AUDIT_RULES_H */
