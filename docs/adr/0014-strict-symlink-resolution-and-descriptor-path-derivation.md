# 14. Strict Symlink Resolution and Descriptor Path Derivation

Date: 2026-12-03

## Context

Previously, `source_dir` was resolved using `realpath()` on the input string before opening the resulting path with `O_NOFOLLOW`. Similarly, `load_ecc_pubkey_evp()` opened `tpm_pubkey` with `O_NOFOLLOW`.

This introduced two security concerns:
1. `realpath()` resolved intermediate parent directory symlinks before ownership and permission checks were executed. If an unprivileged user pointed `source_dir` to a symlink targeting a root-owned directory (e.g. `/root` or `/etc`), the ownership checks passed.
2. A TOCTOU race condition existed between string path resolution (`realpath()`) and descriptor creation (`open()`), allowing an attacker to rename or swap a parent directory component during startup.

## Decision

We introduce a reusable path safety module (`src/path_safety.c`) to mandate atomic descriptor opening without following any symbolic links:

1. **Strict `openat2` Opening via `open_no_symlinks()`**:
   - `source_dir` and daemon `tpm_pubkey` must be opened directly with `openat2` using `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`.
   - If any component of the path (parent, intermediate, or leaf) is a symbolic link or magic link, the kernel rejects the call with `-ELOOP`.
   - Symlinks in configuration paths are forbidden; operators must provide direct canonical paths.

2. **In-Flight Descriptor Validation**:
   - Ownership (`st_uid == 0`) and permission checks (`S_IWGRP | S_IWOTH == 0`) are performed directly on the open file descriptor via `fstat()`.

3. **Canonical Path Derivation via `/proc/self/fd/<fd>`**:
   - The canonical path for audit logging, error messages, and internal routing is derived via `fd_to_canonical_path()` (`realpath("/proc/self/fd/<fd>")`) from the already-opened descriptor.
   - This eliminates all TOCTOU window opportunities, ensuring the opened descriptor and validated path refer to the exact same physical inode.

## Consequences

- Completely eliminates symlink redirection, parent traversal, and TOCTOU races at startup.
- `source_dir` and daemon `tpm_pubkey` cannot reside in or traverse symlinked directories.
- Factored into a reusable `open_no_symlinks` and `fd_to_canonical_path` module across the daemon and cryptographic loaders.
