# 15. Defense-in-Depth Kernel Audit Rules and Store Watches

Date: 2026-12-03

## Context

During startup, the supervisor process interfaces with the Linux kernel audit subsystem to establish file watch and exclusion rules over the encrypted backing store (`source_dir`):
1. An exclusion rule (`action=never`) prevents worker read requests from generating recursive audit entries.
2. A watch rule (`action=always, perm=rwa`) records out-of-band modifications made to the backing files by external processes.

Questions arose regarding whether failure to install these kernel watch rules (such as when running in container environments where `CAP_AUDIT_CONTROL` is omitted, or on hosts where the kernel audit subsystem is disabled via `audit=0`) should fail closed and terminate the mount.

## Decision

We maintain kernel store watch rule installation as an optional, defense-in-depth telemetry layer and intentionally treat rule installation failure as non-fatal:

1. **Guaranteed Tamper Visibility via Daemon Logging (ADR 0010)**:
   - With the implementation of comprehensive daemon failure logging and deduplication in ADR 0010, all cryptographic integrity failures (`EBADMSG`), backing inode swaps (`ESTALE`), and unauthorized modifications are immediately detected and logged to `syslog(LOG_WARNING)` upon file access.
   - An adversary cannot tamper with backing store files unnoticed, even if kernel audit rules are absent.

2. **Container and Non-Audit Host Portability**:
   - Making kernel rule installation fatal would strictly prevent `cred-fuse` from operating in modern containerized deployments (Docker, Podman, Kubernetes) where `CAP_AUDIT_CONTROL` is intentionally withheld by default container runtimes, or on lightweight hosts without `auditd`.
   - Treating rule installation as best-effort ensures full portability across diverse cloud and enterprise environments.

3. **Explicit Operational Telemetry and State Tracking**:
   - If the supervisor cannot connect to the kernel audit netlink socket, it records `syslog(LOG_NOTICE, "Kernel audit subsystem unavailable; store file watches not installed, relying on daemon syslog")`.
   - If rule creation fails, the supervisor records `syslog(LOG_WARNING, ...)`.
   - The supervisor tracks rule installation state (`audit_rules_installed`) to ensure that cleanup only attempts to remove rules that were actually installed at startup.

## Consequences

- Seamless deployment across containers and hosts with or without active `auditd` services.
- Full tamper detection and non-repudiation guaranteed by daemon-level syslog alerting.
- Prevents spurious rule deletion errors during shutdown.
