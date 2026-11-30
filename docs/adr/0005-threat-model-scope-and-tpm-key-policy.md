# 5. Threat Model Scope and TPM Key Authorization Policy

Date: 2026-11-30

## Context

Questions arose regarding whether the persistent TPM 2.0 key should enforce measured-boot authorization policies (such as `PolicyPCR` over PCR 7/11) and restrict sessions via key `authPolicy`. Without PCR-bound authorization policies, an attacker who gains physical possession of the entire host machine or boots an alternate operating system on the same physical hardware could theoretically access the TPM directly to perform cryptographic unsealing.

## Decision

We deliberately define the threat model scope of `cred-fuse` around **backup security and deployment confidentiality**, not defense against physical host capture:

1. **Intended Threat Model**:
   - The primary purpose of `cred-fuse` is to protect credential stores in configuration management, deployment pipelines, backup archives, and disks-at-rest against offline extraction and data exfiltration.
   - Envelopes backed up to external media, copied over networks, or leaked from unmounted storage cannot be decrypted without access to the specific provisioned hardware TPM.

2. **Physical Host Security Scope**:
   - `cred-fuse` is explicitly **not** designed to provide defense against physical machine theft, cold-boot attacks, or unauthorized live-OS booting on the host hardware.
   - Protection against physical host capture and unmeasured boot tampering is the domain of host-level platform security: UEFI Secure Boot, measured boot with full-disk encryption (e.g., `systemd-cryptenroll`/LUKS tied to PCR 7/11), hardware chassis intrusion detection, and host physical access controls.

3. **TPM Key Policy**:
   - Requiring rigid PCR policies or authPolicies in `cred-fuse` would complicate operational deployment, credential rotation, kernel updates, and fleet-wide automation without aligning with the project's design objectives.
   - The persistent key attributes (`fixedTPM|fixedParent|sensitiveDataOrigin|decrypt|noDA`) and session parameter encryption remain sufficient to guarantee hardware binding and transport integrity for legitimate host deployments.

## Consequences

- `mount.cred-fuse` and `cred-decrypt` retain unbound HMAC sessions and do not enforce mandatory PCR authorization policies on the pinned key.
- Physical machine theft and live-OS unsealing fall outside `cred-fuse`'s intended threat boundary.
