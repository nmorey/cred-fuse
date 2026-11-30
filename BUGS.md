# Security Audit Findings & Vulnerabilities: cred-fuse

**Date:** 2026-11-30  
**Audit Scope:** Full repository review (`mount.cred-fuse`, `cred-encrypt`, `cred-decrypt`, `src/`) post-v3 pure ECC transition  
**Auditor:** Principal Security Engineer & Low-Level Systems Security Auditor  
**Status:** All findings identified and remediated.

---

## Executive Summary

An adversarial source code security review was performed across the `cred-fuse` codebase following the migration of the cryptographic architecture to **`CRED_ENV` v3 (Pure ECC NIST P-256 / Multi-Recipient)**. The audit evaluated Linux kernel interfaces, FUSE filesystem operations, TPM 2.0 communication channels (`libtss2`), cryptographic envelope handling, privilege boundaries, and process lifecycle management.

All identified vulnerabilities, operational edge cases, and memory hygiene findings have been remediated and verified through the automated test suite.

---

## Audit Findings & Vulnerability Reports

### Finding 1: `cred-decrypt` Multi-Recipient Envelope Buffer Rejection (`max_enc_size`)
- **Severity:** Medium
- **Location:** `src/cred_decrypt.c:213`
- **Vulnerability Mechanism:** `cred-decrypt` calculated its maximum encrypted input stream size as:
  ```c
  size_t max_enc_size = (size_t)MAX_ALLOWED_FILE_SIZE + sizeof(struct cred_env_hdr);
  ```
  `sizeof(struct cred_env_hdr)` is only 50 bytes (the fixed common and v3 header). It completely omitted the $O(N)$ recipient descriptor table overhead ($N \times 136$ bytes, adding up to 34,816 bytes for 256 recipients). When attempting to decrypt a multi-recipient credential near the 64 KB maximum payload size, `read_all_stream()` encountered `total > max_bytes` and failed with `-EFBIG` (`Error: Encrypted input exceeds maximum envelope size`).
- **Threat Scenario:** Legitimate multi-tenant credentials deployed to multiple servers fail to decrypt via the administrative CLI tool `cred-decrypt` despite being completely valid and accepted by `mount.cred-fuse`, causing operational denial of service during secret inspection or disaster recovery.
- **Concrete Remediation:** Updated `max_enc_size` in `src/cred_decrypt.c` to include `(CRED_ENV_MAX_RECIPIENTS * sizeof(struct cred_env_v3_recipient))`, ensuring consistency with `src/envelope.c`:
  ```c
  size_t max_enc_size = (size_t)MAX_ALLOWED_FILE_SIZE + sizeof(struct cred_env_hdr) +
                        (CRED_ENV_MAX_RECIPIENTS * sizeof(struct cred_env_v3_recipient));
  ```

---

### Finding 2: `tpm_cleanup()` Omission Leading to Residual TPM Key Material on Exit
- **Severity:** Low / Hygiene
- **Location:** `src/main.c:1147`, `src/cred_decrypt.c:261`
- **Vulnerability Mechanism:** `tpm_cleanup()` securely zeroes the pinned public key coordinates (`pinned_key.point`), `pinned_key.key_id`, `pinned_key.name`, and frees cached TCTI strings using `OPENSSL_cleanse`. However, `tpm_cleanup()` was never registered with `atexit()` in `src/main.c`, was omitted on error exits, and was never called in `src/cred_decrypt.c`'s `cleanup:` block.
- **Threat Scenario:** While the OS kernel reclaims memory pages upon process termination, unzeroized public key coordinates and TPM object Names remain in memory until process termination or core dump, increasing the risk of memory disclosure in memory dumps or debugging sessions.
- **Concrete Remediation:**
  1. Registered `atexit(tpm_cleanup)` in `src/main.c` immediately after privilege dropping in the worker process.
  2. Added explicit calls to `tpm_cleanup()` in `src/main.c`'s early error exit paths (`err_early:`).
  3. Added `tpm_cleanup()` to the `cleanup:` handler in `src/cred_decrypt.c`.

---

### Finding 3: Missing Zeroization of `eph_secret` and Heap Buffers on Decryption / Encryption Error
- **Severity:** Low / Hygiene
- **Location:** `src/envelope_v3.c:128-142`, `src/envelope_v3.c:349`, `src/envelope_v3.c:397`, `src/envelope_v3.c:553`
- **Vulnerability Mechanism:**
  1. In `unwrap_key_aes256()`, if `EVP_DecryptUpdate()` or `EVP_DecryptFinal_ex()` failed (e.g. invalid AES-KW integrity check value), the destination buffer `out` could retain partial unwrap bytes written by OpenSSL before error detection without being cleansed.
  2. In `decrypt_envelope_v3()`, if `unwrap_key_aes256()` returned an error, `eph_secret` on the stack was not scrubbed before returning.
  3. In `encrypt_envelope_v3_multi()`, `envelope` was allocated with uninitialized `malloc()`. If an error occurred midway through recipient encryption, `free(envelope)` was called without first zeroing the allocated buffer.
- **Threat Scenario:** An attacker supplying malformed or corrupted envelopes could trigger unwrap errors leaving partially decrypted ephemeral secret bytes in memory or stack frames.
- **Concrete Remediation:**
  1. In `unwrap_key_aes256()`, added explicit `OPENSSL_cleanse(out, 32)` on all failure paths.
  2. In `decrypt_envelope_v3()`, added `OPENSSL_cleanse(eph_secret, sizeof(eph_secret))` on unwrap failure.
  3. In `encrypt_envelope_v3_multi()`, changed `malloc()` to zero-initialized `calloc()`, and added `OPENSSL_cleanse(envelope, total_len)` before `free(envelope)` in the error cleanup block.

---

### Finding 4: Re-assertion of `PR_SET_DUMPABLE` Post-Privilege Drop
- **Severity:** Informational / Hardening
- **Location:** `src/main.c:1146`
- **Vulnerability Mechanism:** On Linux, when a process transitions capability sets via `capset()` or drops privileges, the kernel can reset the process dumpable flag based on `/proc/sys/fs/suid_dumpable`. While `prctl(PR_SET_DUMPABLE, 0)` was called during startup, it was not re-asserted post-`drop_privileges()`.
- **Threat Scenario:** On systems configured with permissive `suid_dumpable` sysctl values, capability set changes could allow core dumps to be generated upon process crash, potentially leaking plaintext credentials cached in the FUSE worker memory.
- **Concrete Remediation:** Explicitly re-asserted `prctl(PR_SET_DUMPABLE, 0)` immediately after successful capability dropping in the worker process.

---

## Historical Findings (Resolved in Previous Audits)

- **TOCTOU in `cred-encrypt` atomic creation**: Resolved using `renameat2` with `RENAME_NOREPLACE`.
- **Plaintext secret retention on `cred-decrypt` failure**: Resolved by unlinking partial output files and zeroizing ciphertext buffers.
- **Data race on `pinned_key.session_aes_bits`**: Resolved using C11 atomic operations (`__atomic_load_n` / `__atomic_store_n`).
- **Memory cleansing of pinned TPM key on cleanup**: Resolved using `OPENSSL_cleanse`.
