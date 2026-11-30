# 4. Inode Identity Binding and Administrative File Rotation

Date: 2026-11-24

## Context

`mount.cred-fuse` binds the backing store's `(st_dev, st_ino)` tuple to in-memory FUSE inode entries during `lookup` and `readdir`, and checks it in `open()` (`check_inode_identity`) to detect file swaps. Questions arose during security review as to whether updating this identity on re-lookup could allow file swap laundering if an inode's backing file changed.

## Decision

We deliberately allow `set_inode_identity` to update `(st_dev, st_ino)` upon re-lookup and `readdir`:

1. **Backing Store Access Control**: All directories in the backing store must be owned by root (`uid == 0`) and strictly non-group/world-writable (`open_and_validate_path`). Unprivileged users cannot create, delete, or swap files in the backing store.
2. **Administrative Rotation**: When an administrator rotates or updates a credential file (e.g., using `cred-encrypt`), the underlying file receives a new inode number. Allowing re-lookup to update the identity ensures that legitimate administrative updates are recognized without requiring a daemon restart.
3. **Open-Time Race Protection**: `check_inode_identity` still prevents file swaps within an active `open()` request, since the open file descriptor's `fstat` identity is verified before decryption.
4. **Service UID Ownership and AAD Integrity**: Backing regular files are intentionally permitted to be owned by non-root service accounts (`st_uid != 0`). This allows FUSE with `default_permissions` to transparently enforce POSIX DAC reader authorization based on file ownership without requiring out-of-band ACL mappings. Group and world write bits (`S_IWGRP | S_IWOTH`) are strictly rejected on regular files, and all parent directories must be root-owned. While a service account may modify or recreate its own credential file, CRED_ENV v3 AAD cryptographic binding (binding both relative path and permissions mode) prevents copying ciphertext from other credentials. Any self-modification by a service account affects only its own credentials and cannot compromise other tenants or the host.
5. **Backing Store File Types and Administration**: All directories in the backing store are strictly root-writable. Because unprivileged callers cannot create filesystem nodes (`mknod`, `mkfifo`), the backing store is trusted by administrative policy to contain only valid credential files and directories. Any non-regular files or devices present in the directory are rejected upon `fstat` inspection, and `openat2` enforces `O_NOCTTY` to prevent controlling terminal acquisition.
6. **Store Sizing and Inode Table Limits**: `cred-fuse` is designed specifically for system services requiring access to managed credentials. The inode table is intentionally fixed at 8,192 entries with unreferenced inode eviction, which exceeds any realistic credential deployment for a single host. The root operator is responsible for maintaining a clean backing store; encountering unsupported versions or exceeding inode limits generates explicit error messages and logs so administrators are actively informed of unexpected files or misconfigurations rather than having issues masked.

## Consequences

- Inode identities update naturally when files are rotated by root in the backing store.
- Backing regular files can be owned by service accounts to naturally drive POSIX DAC reader permissions.
- Ciphertext relocation across files is cryptographically defeated by AAD validation.
- Backing store contents are governed by root DAC and trusted to contain only regular credential files and directories.
- Inode table sizing (8,192 entries) and explicit error logging on unsupported files are intentional design constraints.
- Future security audits must not treat re-lookup identity updates, non-root regular file ownership, non-regular file open sequencing, or inode capacity boundaries as security vulnerabilities.
