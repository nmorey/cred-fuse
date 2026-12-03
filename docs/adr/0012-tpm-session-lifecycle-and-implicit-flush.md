# 12. TPM Authorization Session Lifecycle and Implicit Flush Invariant

Date: 2026-12-03

## Context

In `src/tpm_esys.c`, `tpm_ecdh_zgen()` creates a transient HMAC parameter-encryption session (`TPM2_SE_HMAC`) to encrypt and decrypt sensitive ECDH point parameters across the TCTI transport bus. Following successful execution of `Esys_ECDH_ZGen()`, the cleanup flag `session_need_flush` is cleared (`session_need_flush = 0`), bypassing the explicit `Esys_FlushContext()` call during normal function exit.

Questions arose during security reviews as to whether omitting an explicit `Esys_FlushContext()` on the successful path leaks active TPM session context slots into the hardware session table.

## Decision

We document the cryptographic and hardware session lifecycle mandated by the TCG TPM 2.0 specification and affirm that the existing implementation is correct:

1. **TCG TPM 2.0 Specification Mandated Auto-Flush**:
   - Per TCG TPM 2.0 Architecture Specification (Part 1, §19.6.14, "continueSession"), the `continueSession` attribute (bit 0 of `TPMA_SESSION`) governs session lifetime.
   - The transport session attributes configured in `tpm_esys.c` are:
     ```c
     TPMA_SESSION session_attrs = TPMA_SESSION_DECRYPT | TPMA_SESSION_ENCRYPT;
     ```
   - Because `TPMA_SESSION_CONTINUESESSION` is CLEAR (0), this establishes a single-use command session.
   - The TPM 2.0 hardware automatically closes, invalidates, and flushes the session context from internal TPM RAM immediately upon completing command execution and transmitting the response.

2. **Rejection of Redundant Post-Execution Flush**:
   - Once a command completes with `continueSession = 0`, the session handle ceases to exist in the TPM.
   - Calling `Esys_FlushContext()` on that handle afterwards is invalid and causes the TPM to return `TPM_RC_HANDLE` (0x1cb: `the handle is not correct for the use`).

3. **Explicit Flush Exclusively for Aborted Error Paths**:
   - If `Esys_TRSess_SetAttributes()` fails or `Esys_ECDH_ZGen()` encounters an error before the TPM consumes the session, the session remains loaded in TPM memory.
   - The flag `session_need_flush = 1` is maintained exclusively for these pre-execution failure paths, ensuring `Esys_FlushContext()` cleanly reclaims the slot when the command did not execute.

## Consequences

- Prevents regressions caused by redundant flush attempts against invalidated session handles.
- Formally records the hardware TPM session lifecycle invariant to avoid false-positive findings in future security reviews.
