#ifndef CRED_FUSE_SANDBOX_H
#define CRED_FUSE_SANDBOX_H

/*
 * Install worker seccomp-bpf filter and memory protections.
 * Blocks dangerous syscalls (open_by_handle_at, name_to_handle_at, ptrace,
 * setns, unshare, mount, etc.) returning EPERM.
 * Returns 0 on success, or -1 on fatal error.
 */
int sandbox_worker_apply(void);

#endif /* CRED_FUSE_SANDBOX_H */
