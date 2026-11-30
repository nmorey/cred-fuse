# 6. Audit Failure Filtering and Log Saturation Prevention

Date: 2026-11-30

## Context

The cred-fuse daemon interfaces with the Linux kernel audit subsystem (`auditd`) via Netlink to record credential access. Questions arose regarding whether the daemon should record audit entries for all error conditions (such as cryptographic integrity errors `EBADMSG`, key rejections `EKEYREJECTED`, unsupported versions `EPROTONOSUPPORT`) and for access denials against unprivileged callers (`is_allowed_caller()`).

## Decision

We deliberately restrict kernel audit failure records to standard POSIX DAC authorization failures (`EACCES` and `EPERM`) and keep unprivileged caller denials (`is_allowed_caller()`) completely silent:

1. **Log Saturation and Backlog Exhaustion Defense**:
   - Emitting audit records for repeated non-DAC errors or failed cryptographic operations opens an audit backlog exhaustion vector. If a service loops or continuously accesses a malformed, moved, or corrupted credential, an unbounded stream of audit events would rapidly saturate the kernel netlink audit queue, potentially causing queue drops or system stalls.
   - Non-DAC errors (such as `EBADMSG`, `EKEYREJECTED`, and `EPROTONOSUPPORT`) are returned directly to the calling application via `errno`, where the caller's own service logging can report operational issues without polluting the host audit trail.

2. **Silent Unprivileged User Gate**:
   - `is_allowed_caller()` blocks interactive and unprivileged users (UID >= 1000) from querying or listing the mount.
   - If denials for unprivileged users generated audit messages, any unprivileged user on the host could weaponize the daemon by issuing high-frequency filesystem operations (e.g., looping `ls /credentials`) to flood `auditd` and exhaust disk space or audit buffers.
   - Replying immediately with `EACCES` without audit interaction ensures that unprivileged users cannot generate netlink audit traffic.

## Consequences

- Only genuine authorization denials (`EACCES`/`EPERM`) on allowed caller requests generate audit failure records.
- Cryptographic errors and unprivileged caller probes are returned via standard error codes without creating kernel audit traffic.
- Future audits must not flag the absence of audit records for non-DAC errors or unprivileged caller rejections as missing telemetry.
