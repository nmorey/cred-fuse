# 9. Deprecation of tabrmd and Requirement of In-Kernel TPM Resource Manager

Date: 2026-12-02  
Status: Accepted  
Supersedes: ADR 0003

## Context

`cred-fuse` historically supported the userspace `tabrmd` (TPM2 Access Broker & Resource Management Daemon) D-Bus TCTI backend alongside character device interfaces. Supporting `tabrmd` introduced significant architectural complexity and operational risks:

1. **Threading and Fork Hazards**:
   - `tabrmd` relies on D-Bus IPC, GLib event loops, and background worker threads.
   - Under supervisor/worker process isolation and `fuse_daemonize()`, background threads and D-Bus IPC sockets do not survive `fork()`, resulting in broken D-Bus connections, thread deadlocks, and 25-second timeouts in worker daemons.
   - To work around these limitations, `cred-fuse` previously relied on an internal self-re-exec mechanism (`execv("/proc/self/exe", argv)`) and execution phase environment variables (`_CREDFUSE_LOCKOUT_CHECKED`), as documented in ADR 0003.

2. **Supply Chain and Dependency Footprint**:
   - Supporting `tabrmd` required external system dependencies (`tpm2.0-abrmd`, D-Bus system bus daemon, `libtss2-tcti-tabrmd`), expanding the trusted computing base and privilege-separation boundary.

3. **Maturity of In-Kernel TPM Resource Manager**:
   - The Linux kernel has provided an in-kernel TPM resource manager (`/dev/tpmrm0`) since kernel 4.12. In all supported target distributions (kernel >= 5.15), `/dev/tpmrm0` is ubiquitously available and provides robust hardware session virtualization, context swapping, and concurrent access arbitration directly in kernel space via standard character device file descriptors.

## Decision

We have completely removed support for the `tabrmd` TCTI backend and standardized exclusively on the in-kernel TPM resource manager:

1. **Removal of tabrmd Support**:
   - Deleted the `tabrmd:` TCTI parsing logic and bus type validation.
   - Dropped packaging and build requirements on `tpm2.0-abrmd` in `cred-fuse.spec`, requiring only `libtss2-tcti-device0`.
   - Updated systemd mount examples and documentation to target `/dev/tpmrm0`.

2. **Strict TCTI Scheme Enforcement**:
   - Set the default TCTI configuration string to `device:/dev/tpmrm0`.
   - Restrict allowed production TCTI strings strictly to the kernel resource manager pattern (`device:/dev/tpmrm*`). Unmanaged direct TPM devices (`/dev/tpm0`) are rejected to prevent concurrent session thrashing.
   - Permit `swtpm:path=...` solely when compiled under `CRED_FUSE_INSECURE_TEST_BUILD` for automated test suites.

3. **Elimination of Self-Re-Exec Workaround**:
   - Because `/dev/tpmrm0` is accessed through standard synchronous file descriptor I/O without background threads, `tpm_check_health()` opens, queries, and closes the TPM cleanly in the foreground.
   - Removed `_CREDFUSE_LOCKOUT_CHECKED`, the `execv` re-exec loop, and associated signal handling workarounds.
   - Retained the fail-fast administrative mount refusal when the TPM reports global dictionary attack lockout.

## Consequences

- Completely eliminates fork/thread safety issues, D-Bus disconnects, and background IPC deadlocks.
- Reduces the binary and daemon attack surface by eliminating D-Bus system bus IPC.
- Cleans up process execution lifecycle: supervisor forks worker directly from a clean, single-threaded environment.
- Supersedes ADR 0003; references to foreground re-exec are retained only for historical context.
