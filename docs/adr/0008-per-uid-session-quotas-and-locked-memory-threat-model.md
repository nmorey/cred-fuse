# 8. Per-UID Session Quotas and Locked Memory Threat Model

Date: 2026-12-02

## Context

Questions arose regarding whether `cred-fuse` should enforce a global ceiling across all open credential sessions in addition to per-UID quotas, given that active credential sessions reside in non-swappable physical RAM (`mlockall`). If every system daemon (UID < 1000) simultaneously opened the maximum allowed number of files (`session_max_open_files`), aggregate memory consumption could theoretically scale with the number of active system UIDs.

## Decision

We deliberately maintain strict per-UID session quota isolation and reject a shared global open file ceiling:

1. **Guaranteed Service Availability and Starvation Prevention**:
   - System services (UID < 1000) require deterministic access to hardware-decrypted secrets during boot, credential re-reads, and daemon restarts.
   - A global open-file quota creates a cross-service denial-of-service vector: a single misconfigured, leaking, or rogue daemon could exhaust the global pool, starving unrelated system-critical daemons (e.g., networking, identity, storage) of access to their credentials.
   - Dedicated slots for system UIDs ensure that one service's resource consumption cannot impact the operational availability of another.

2. **System Compromise Threat Model**:
   - The theoretical worst-case scenario (every system UID actively opening their maximum file quota simultaneously) requires either an unrealistic number of independent system services all concurrently running and misbehaving, or host-wide compromise across hundreds of distinct system accounts.
   - If hundreds of system daemons are simultaneously compromised or malfunctioning to the extent of opening thousands of credentials concurrently, the entire host is catastrophically compromised. In such a scenario, kernel OOM or process termination is an expected failure mode, not a vulnerability introduced by the filesystem.

3. **Non-System User Confinement and Entrypoint Lockout**:
   - In production builds, interactive and unprivileged users (UID >= 1000) are blocked at the FUSE entrypoint (`is_allowed_caller()`), denying all path resolution, metadata queries, and reads with `EACCES`.
   - In the session manager, UIDs >= 1000 map to a single shared slot (`slot 1000`) limited to `session_max_open_files`, providing an internal defense-in-depth quota boundary in test builds (`CRED_FUSE_INSECURE_TEST_BUILD`) or if unprivileged access were ever explicitly relaxed.

## Consequences

- Active open credential limits remain isolated strictly per UID slot.
- No single daemon can starve other system services of open credential slots.
- Future security audits must recognize that per-UID quota isolation without a global ceiling is an intentional architectural design decision.
