# Agent & Developer Guidelines for cred-fuse

`cred-fuse` is a security-critical FUSE filesystem and CLI suite for hardware TPM 2.0 credential management. All human contributors and AI agents must strictly adhere to these rules.

---

## 1. Documentation Structure & Hierarchy

Keep documentation synchronized with the code. Never leave documentation updates for a separate follow-up:

- **`README.md`**: User- and operator-facing documentation. Any change affecting CLI arguments, mount options, operator workflows, or deployment architecture must be reflected here.
- **`docs/arch/`**: Current system architecture and specifications:
  - `docs/arch/README.md`: System topology, supervisor/worker process isolation, request lifecycles, and concurrency models. Any architectural change must be documented here.
  - `docs/arch/cred-env-v3.md`: Cryptographic envelope binary layout, key derivation schedule, and AAD binding rules.
- **`docs/adr/`**: Numbered Architecture Decision Records (ADRs). ADRs record historical context and rationale. Do not edit accepted ADRs to reflect changes; author a new numbered ADR instead (e.g., `0009-...`).
- **`docs/TESTING.md`**: Testing guides, harness architectures, and E2E procedures. Any change to test flags, build tiers, or test fixtures must be reflected here.

---

## 2. Testing & Verification Requirements

- **Pre-Commit Mock Suite**: The unit and mock test suite must pass before any commit. It must be built with `-DCRED_FUSE_INSECURE_TEST_BUILD=ON`:
  ```bash
  mkdir -p build && cd build
  cmake -DCRED_FUSE_INSECURE_TEST_BUILD=ON ..
  make -j$(nproc)
  ctest --output-on-failure
  ```
- **New Features & Bugfixes**: Every new feature or fix should be accompanied by relevant unit tests in `tests/mock/` and/or end-to-end test cases in `tests/e2e/cases/` where sensible.
- **Live E2E Gate for Non-Trivial Changes**:
  - The AI agent must **NEVER** run live E2E hardware tests (`tests/e2e/run.sh` or `sudo`) itself.
  - For non-trivial modifications (anything touching crypto, process privileges, capability dropping, FUSE request routing, memory management, or inode tracking), the AI agent **must ask the user to run the live E2E test suite on their host and wait for written user confirmation of success before proceeding**:
    ```bash
    (rm -rf build-live && mkdir build-live && cd build-live && cmake .. && make -j$(nproc))
    sudo ./tests/e2e/run.sh \
      --bin-dir ./build-live \
      --daemon-user <daemon_user> \
      --regular-user <regular_user> \
      --tpm-pubkey /etc/cred-fuse/tpm_pubkey.pem
    ```

---

## 3. Code Architecture & Modularity

- **Keep `src/main.c` minimal**: FUSE lowlevel callback dispatch, command-line parsing, and process isolation belong in `main.c`. Filesystem routing and directory safety belong in `backing_store.c`, cryptographic parsing belongs in `envelope_v3.c`, session tracking belongs in `cred_session.c`, and memory locking belongs in `secure_mem.c`.
- **Fail-Closed Semantics**: Any integrity check failure (tampered AAD, mismatched inode identity, exceeded UID quota, TPM lockout) must fail closed with clean, explicit error codes (`EACCES`, `EBADMSG`, `EMFILE`, `EPERM`) and trigger an audit failure event via `audit_log_auth_failure`.

---

## 4. Mandatory Security Review & Invariants

Every code change must be reviewed against these non-negotiable security invariants before being committed:

1. **Page-Locked Memory Allocation**: Plaintext credential material and unwrapped keys must **never** be allocated with raw `malloc()`. Always use `malloc_mlock()` or the `cred_session_acquire()` lifecycle.
2. **Immediate Zeroization**: Plaintext buffers, KEKs, and ephemeral keys must be explicitly cleansed with `OPENSSL_cleanse()` immediately upon release or failure before freeing.
3. **No Page Caching**: FUSE `open()` must always set `fi->direct_io = 1` for credential files so plaintext is never cached in kernel page cache.
4. **No Secret Leakage**: Plaintext secrets, raw keys, or sensitive envelope payloads must never be written to `syslog()`, stdout/stderr, or error replies.
5. **Cryptographic Binding Integrity**: Path and octal permissions mode are bound to AAD (`rel_path:mode`). File routing logic must never bypass this authentication.
6. **Privilege Dropping**: The worker process must always drop to an unprivileged system UID (`cred-fuse` / `nobody`), maintain `PR_SET_NO_NEW_PRIVS`, drop unnecessary capabilities, and keep `PR_SET_DUMPABLE = 0`.
7. **POSIX ACL Rejection**: Unauthenticated POSIX ACLs (`system.posix_acl_*`) must never override DAC mode bits authenticated in the envelope.

---

## 5. Git & Commit Hygiene

- **Conventional Commits**: Format commit messages as `type(scope): description` (e.g., `fix(inode): ...`, `docs(testing): ...`).
- **Clean Commits**: Never stage or commit build directories (`build/`, `build-live/`), IDE metadata (`.idea/`, `.vscode/`), local configuration files, or temporary artifacts.
- **Explicit User Confirmation Required Before Committing**:
  - The AI agent must **always ask for and receive explicit user confirmation before committing changes**, unless the user's initial prompt explicitly instructed to do and commit in the same request.
  - Having been authorized to commit a previous change does **not** grant blanket permission to commit subsequent changes. Every commit must be individually confirmed.
