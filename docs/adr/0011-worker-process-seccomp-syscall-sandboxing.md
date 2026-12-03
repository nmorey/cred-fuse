# 11. Worker Process Seccomp Syscall Sandboxing and Memory Protection

Date: 2026-12-03

## Context

The cred-fuse worker process executes with dropped unprivileged credentials (`cred-fuse` / `nobody`), but retains `CAP_DAC_READ_SEARCH` and `CAP_AUDIT_WRITE`. Retaining `CAP_DAC_READ_SEARCH` is required because backing credential files are often mode `0600` owned by distinct system accounts (e.g. `postfix:postfix`), which unprivileged users cannot read under standard DAC.

However, `CAP_DAC_READ_SEARCH` grants the kernel privilege to invoke `open_by_handle_at(2)` and `name_to_handle_at(2)`, which can resolve and reopen arbitrary filesystem inodes across the host outside the designated credential store. In addition, an unconstrained worker process could attempt mount or namespace manipulations (`setns`, `unshare`, `mount`) or memory manipulation (`ptrace`) if an attacker ever achieved code execution through a parser regression.

## Decision

We introduce a dedicated sandboxing module (`src/sandbox.c`) applied to the worker immediately following privilege dropping and before entering the FUSE event loop:

1. **Seccomp-BPF Denylist via `libseccomp`**:
   - The filter initializes with a default allow policy (`SCMP_ACT_ALLOW`) to guarantee that future glibc, libfuse, and crypto library updates will not break existing operational syscalls (avoiding the fragility of strict allowlists).
   - The filter denies dangerous escape, file-handle, namespace, and mount manipulation syscalls, returning `-EPERM`:
     - `open_by_handle_at` and `name_to_handle_at` (neutralizing file-handle host traversal)
     - `ptrace` (blocking process tracing and inspection)
     - `setns` and `unshare` (blocking namespace transitions)
     - `mount`, `umount2`, `pivot_root`, `move_mount`, and `open_tree` (blocking VFS and mount tree changes)

2. **Memory Hardening**:
   - `prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN)` is applied to enforce W^X (Memory-Deny-Write-Execute), preventing pages from being simultaneously writable and executable.
   - When running without global mlock (`!mlockall_active`), allocations in `malloc_mlock` apply `MADV_DONTDUMP` and `MADV_WIPEONFORK`, while steady-state daemon execution with `mlockall` preserves standard chunk allocation to prevent page-rounding memory bloat. Core dump protection in the daemon is enforced globally via `PR_SET_DUMPABLE=0` and `RLIMIT_CORE=0`.

3. **Retention of Necessary Operational Capabilities**:
   - `CAP_DAC_READ_SEARCH` remains constrained exclusively to `openat2` calls with `RESOLVE_BENEATH` relative to `source_dir_fd`.
   - `CAP_AUDIT_WRITE` is retained for local netlink audit emission under unprivileged UID execution with `PR_SET_NO_NEW_PRIVS`.

## Consequences

- Direct file-handle access outside the backing store is blocked at the kernel syscall boundary with `EPERM`.
- Complete isolation against namespace hopping, mount manipulation, and process tracing.
- Zero maintenance fragility across Linux distributions and glibc versions.
