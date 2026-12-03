# 16. Strict Mount Option Allowlisting

Date: 2026-12-03

## Context

Previously, `mount.cred-fuse` matched mount options against a narrow denylist of forbidden flags (`rw`, `suid`, `dev`, `exec`, and `-d/debug`). Any option not explicitly caught by the denylist was forwarded through `opt_proc()` to libfuse and the Linux kernel mount syscall.

This presented a hardening weakness:
- Any unrecognized or future mount option (such as `rootmode=0777`, `user_id=<UID>`, `group_id=<GID>`, or `auto_unmount`) passed via configuration wrappers or templates was silently accepted.
- Unvetted options could alter kernel VFS permissions, root inode mode interpretation, or caching semantics without daemon awareness.

## Decision

We replace the open option passthrough with a strict, fail-closed option allowlist in `src/main.c`:

1. **Explicit Option Specification**:
   - `cred_opts` enumerates all supported daemon options (`tpm_handle=%s`, `tpm_pubkey=%s`, `tcti=%s`, `max_open_files=%d`, `max_file_size=%d`, `max_threads=%d`).
   - Standard and hardened FUSE options are explicitly allowlisted (`ro`, `default_permissions`, `allow_other`, `nosuid`, `nodev`, `noexec`, `clone_fd`, `fsname=%s`, `subtype=%s`).
   - Standard CLI operational flags are allowlisted (`-f`, `--foreground`, `-s`, `--singlethread`, `-h`, `--help`, `-V`, `--version`).

2. **Strict Rejection of Unmatched Options**:
   - When `fuse_opt_parse` processes an option not matched in the allowlist table, it invokes `opt_proc()` with `FUSE_OPT_KEY_OPT`.
   - `opt_proc()` rejects any unmatched option with an explicit diagnostic message (`Error: Unknown or unsupported mount option '%s'`) and returns `-1`, aborting daemon startup.

3. **Positional Parameter Bounding**:
   - Non-option arguments are strictly bounded: the first non-option argument is consumed as `source_dir`, the second as `mountpoint`, and any extraneous positional argument is rejected with an error.

## Consequences

- Prevents accidental or adversarial weakening of filesystem semantics through unrecognized FUSE options.
- Enforces strict fail-closed input validation across all invocation paths (command line, `/etc/fstab`, and systemd `.mount` units).
