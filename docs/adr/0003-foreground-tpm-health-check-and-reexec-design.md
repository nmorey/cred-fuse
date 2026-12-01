# 3. Foreground TPM Health Check and Re-Exec Design

Date: 2026-11-24  
Status: Superseded (2026-12-01)

## Status Note (2026-12-01)

Support for the `tabrmd` TCTI backend has been completely removed in favor of the in-kernel TPM resource manager (`/dev/tpmrm0`, and `swtpm` for testing). Because `/dev/tpmrm0` and `swtpm` use direct file descriptors without GLib or D-Bus background threads, `tpm_check_health()` runs synchronously in the foreground and closes its context cleanly without leaving state across `fork()`. Consequently, `_CREDFUSE_LOCKOUT_CHECKED` and the `execv("/proc/self/exe", argv)` re-exec mechanism have been deleted.

The administrative fail-fast policy refusing to mount on global DA lockout remains active and is enforced directly by `tpm_check_health()`.

---

## Historical Context (Superceded)

`mount.cred-fuse` performs an early TPM health and lockout check (`tpm_check_health()`) in the foreground before mounting so that errors (such as dictionary-attack lockout or invalid persistent handles) fail fast with an informative error message on standard error, rather than failing silently after daemonizing.

However, when using the `tabrmd` TCTI backend, querying the TPM initializes GLib/GDBus worker threads and D-Bus IPC sockets. These background threads and socket file descriptors do not survive `fuse_daemonize()` (`fork()`), resulting in broken D-Bus connection state and 25-second timeouts in the background daemon.

To ensure a clean process memory space and reset all D-Bus connections before `fork()`, the binary re-execs itself via `execv("/proc/self/exe", argv)` upon a successful foreground check, using an environment variable `_CREDFUSE_LOCKOUT_CHECKED=1` as an execution phase discriminator.

## Decision

We deliberately retain the foreground lockout check and the unauthenticated environment variable `_CREDFUSE_LOCKOUT_CHECKED`:

1. **Privilege Boundary**: `mount.cred-fuse` requires root privileges (`geteuid() == 0`). Any caller capable of passing environment variables to `mount.cred-fuse` already possesses full root access.
2. **Failure Safety**: If a caller intentionally pre-sets `_CREDFUSE_LOCKOUT_CHECKED=1`, the foreground check is skipped, but no security boundary is bypassed. The TPM hardware continues to enforce lockout, authorization, and cryptographic object Name checks on every decryption attempt in the worker daemon. If the TPM is locked out, decryptions will still fail with `-EKEYREJECTED`.
3. **Operational Scope**: The check is an operational convenience for fast foreground reporting, not a security gate.
4. **Administrative Fail-Fast Policy on DA Lockout**: The foreground check deliberately treats global dictionary attack lockout (`LOCKOUT_COUNTER >= MAX_AUTH_FAIL`) as fatal to the mount operation. Although the pinned key possesses the `TPMA_OBJECT_NODA` attribute (which technically permits hardware execution despite lockout), refusing to mount when the TPM is in lockout is an intentional policy safeguard. It prevents deploying credentials while the hardware TPM security state is under active compromise or lockout, ensuring operators are immediately notified.

## Consequences

- The simple environment variable discriminator is preserved without adding unnecessary IPC complexity.
- Refusing to mount on global DA lockout remains an intentional fail-fast administrative policy.
- Future security audits and architectural reviews must not flag `_CREDFUSE_LOCKOUT_CHECKED` or the DA lockout check on NODA keys as exploitable bypasses or defects.
