# 10. Audit Failure Deduplication and Integrity Event Logging

Date: 2026-12-03

## Context

ADR-0006 restricted kernel audit failure records to standard POSIX DAC authorization failures (`EACCES` and `EPERM`) to prevent netlink queue saturation from high-frequency error bursts. However, this restriction suppressed visibility into critical security and cryptographic failure conditions—specifically cryptographic authentication/AAD tag mismatches (`EBADMSG`), backing store inode identity swaps (`ESTALE`), TPM authorization failures or dictionary-attack lockouts (`EKEYREJECTED`), and per-UID credential quota exhaustion (`ENFILE`).

At the same time, routine DAC denials (`EACCES`) can be repeatedly triggered if a service probes files it cannot access. A simple error filter is insufficient because:
1. Auditing all failures without dampening allows a looping daemon to flood kernel audit logs with `EACCES`.
2. Restricting audit logs only to DAC failures leaves tampering and hardware lockouts completely silent.
3. Path-based rate-limiting can be bypassed if an attacker rotates across multiple file paths in a round-robin manner.

## Decision

We update the audit architecture to record all security-relevant authorization and integrity failures while introducing an independent per-`(UID, ERR)` deduplication and suppression engine:

1. **Failure Scope**:
   - Security-relevant failures (`EACCES`, `EPERM`, `EBADMSG`, `ESTALE`, `EKEYREJECTED`, `ENFILE`, `EPROTONOSUPPORT`, and `EIO`) are processed by the audit failure subsystem.
   - Benign missing file lookups (`ENOENT`) during path resolution bypass audit generation.
   - Unprivileged users (UID >= 1000) remain silently blocked at the FUSE entrypoint (`is_allowed_caller()`).

2. **Per-`(UID, ERR)` Deduplication Window**:
   - Each `(UID, ERR)` pair operates its own independent suppression window (5 seconds).
   - A statically sized table `[MAX_SYSTEM_UID][AUDIT_ERR_COUNT]` provides $O(1)$ lookup and state tracking with zero dynamic heap allocation during failure processing.
   - The first failure for a `(UID, ERR)` pair is transmitted immediately with full path and caller context.
   - Subsequent failures matching the same `(UID, ERR)` within the 5-second window increment a suppression counter and bypass message formatting and netlink transmission.
   - Keying by `(UID, ERR)` rather than path ensures that round-robin file probing cannot bypass rate limiting, and an `EBADMSG` or `EKEYREJECTED` alert is never delayed or blocked by concurrent `EACCES` traffic from the same caller.

3. **Background Flush Timer and Continuous Flood Handling**:
   - A dedicated background thread monitors active suppression buckets and flushes a rate-limit summary record (`op=rate_limit uid=<UID> res=failed error="<error>" suppressed=<count> window=5s`) when the window elapses.
   - If failures continue arriving when the window elapses, the bucket emits the summary and remains active without re-emitting individual full log records, emitting only periodic summary counts until the flood subsides.
   - An active bucket is deactivated only after a full quiet window (suppressed count == 0).
   - Clean shutdown flushes all pending counts and terminates the worker.

4. **Modular Subsystem Separation**:
   - Kernel audit rule management and store watches are compartmentalized in `audit_rules.c`.
   - Runtime audit message logging, token bucket rate-limiting, and failure deduplication reside in `audit.c`.

5. **Independent Success Token Bucket & Syslog Fallback**:
   - Success audit logging (`audit_log_open_success`) uses an independent token bucket (20/s, burst 50) isolated from failure events.
   - Integrity and hardware failures (`EBADMSG`, `ESTALE`, `EKEYREJECTED`, `ENFILE`, `EPROTONOSUPPORT`) or audit netlink failures log a fallback warning to `syslog(LOG_WARNING)` using the same deduplicated suppression semantics.

## Consequences

- Full non-repudiation and visibility for cryptographic tampering, inode swaps, and TPM lockouts without log blindness.
- Complete defense against log flooding from misconfigured or adversarial daemons cycling on denied credentials.
- Supersedes the failure filtering policy established in ADR-0006.
