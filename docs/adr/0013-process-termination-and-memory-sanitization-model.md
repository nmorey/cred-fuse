# 13. Process Termination and Memory Sanitization Model

Date: 2026-12-03

## Context

During steady-state filesystem operations, `cred-fuse` enforces rigorous cryptographic memory hygiene: decrypted credential plaintexts are stored in locked memory buffers (`malloc_mlock`), protected from core dumps via `PR_SET_DUMPABLE=0`, and explicitly scrubbed with `OPENSSL_cleanse()` upon file closure (`cred_session_release()`).

Questions arose during security reviews regarding the behavior when the daemon process terminates abruptly (e.g. via `SIGTERM`, supervisor shutdown, or unmount) while consumer services still maintain open file descriptors. In this scenario, client-side descriptors are not closed prior to daemon termination, meaning FUSE `release` callbacks are not dispatched, and active sessions are not individually passed through `cred_session_release()` before `_exit()`.

Consideration was given to introducing a global registry of active sessions protected by a mutex to walk and zeroize all open sessions on termination.

## Decision

We deliberately reject introducing a global mutex and linked-list tracking across active credential sessions, and instead rely on OS kernel page sanitization and platform-level security controls upon process termination:

1. **Kernel Page Sanitization Guarantee**:
   - In the Linux virtual memory architecture, the kernel page allocator unconditionally zeroes all anonymous physical memory pages (`clear_page()`) before reassigning them to any other process or page cache.
   - Once the worker process exits via `_exit()`, freed physical pages cannot be inspected or reclaimed by any other user-space process on the host.

2. **Concurrency and Reliability Preservation**:
   - Tracking active sessions in a shared linked list would require a global mutex across all concurrent worker threads in `fuse_session_loop_mt` during `open()` and `release()` operations.
   - Introducing global locking and dynamic list pointer manipulation increases lock contention and introduces failure modes (such as list corruption or deadlocks under abrupt thread interruption) for no measurable security benefit within the project's threat model.

3. **Alignment with Established Threat Model (ADR 0005)**:
   - Physical memory extraction (cold-boot attacks, physical DRAM inspection, DMA attacks) and machine hibernation are explicitly outside the threat model of `cred-fuse`, as established in ADR 0005.
   - An attacker with root capabilities or physical hardware bus access can read credential contents directly from the active FUSE mount or running process memory; protecting freed memory against physical DRAM probing after process death is the responsibility of platform-level hardware security (RAM encryption, chassis intrusion detection, secure suspend).

## Consequences

- Steady-state credential hygiene continues to enforce immediate zeroization with `OPENSSL_cleanse()` and `free_munlock()` on standard file close.
- Process termination relies on Linux kernel page zeroing, `PR_SET_DUMPABLE=0`, and `mlockall`.
- `cred_session` retains its zero-contention, lock-free operational design.
- Reaffirms the physical threat model boundaries defined in ADR 0005.
