# 7. Decoupling UID/GID Ownership from Cryptographic Envelope

Date: 2026-11-30

## Context

Questions arose regarding whether target file ownership (`st_uid` and `st_gid`) should be cryptographically bound into the envelope's Authenticated Additional Data (AAD) alongside the relative path and permissions mode.

## Decision

We deliberately exclude `uid` and `gid` from the cryptographic AAD and rely on the local filesystem's backing inode ownership:

1. **Multi-Host and Fleet Portability**:
   Across different Linux distributions, images, and containerized hosts, numeric UIDs and GIDs for identical service accounts (e.g., `nginx`, `postfix`, `mysql`) frequently differ (e.g., UID 104 on Debian vs UID 51 on openSUSE). Binding numeric UIDs into the cryptographic AAD would prevent sharing a multi-recipient envelope across heterogeneous nodes in a fleet or cluster.
2. **Separation of Encryption and Deployment Concerns**:
   CRED_ENV v3 binds the relative namespace (`path`) and permissions mask (`mode`). The actual target service assignment is a local deployment concern properly managed by configuration management tools (RPM packaging, Ansible, Puppet, `chown`).
3. **Decoupled Encryption Tooling**:
   Operators and CI pipelines creating encrypted envelopes with `cred-encrypt` do not need prior knowledge of internal numeric UID assignments across target machines, and manual break-glass recovery (`cred-decrypt`) does not depend on local UID matching.

## Consequences

- Encrypted envelopes remain portable across nodes with different local UID/GID assignments.
- Runtime access control is enforced by standard POSIX DAC (`default_permissions`) based on the backing inode's local ownership.
- Future audits must recognize that decoupling UID/GID from cryptographic AAD is an intentional architectural design.
