# cred-fuse Architecture Guide

This document describes the runtime architecture, subsystem boundaries, data flows, and security invariants of `cred-fuse`. It serves as the primary system reference for developers and AI coding agents.

For historical design decisions and trade-offs, consult the Architecture Decision Records in [`docs/adr/`](./adr/).

---

## 1. System Overview & Binaries

`cred-fuse` provides on-demand, hardware-bound credential decryption over a read-only FUSE filesystem, alongside CLI authoring tools. Plaintext secrets exist in memory **only** while a consuming process holds an open file descriptor.

```
                      ┌──────────────────────────────────────┐
                      │    cred-encrypt (Authoring Tool)     │
                      │  • Offline / Multi-recipient (v3)    │
                      │  • Binds path & mode to AAD          │
                      └──────────────────┬───────────────────┘
                                         │
                                         ▼ (Encrypted *.cred files)
┌────────────────────────────────────────┴────────────────────────────────────────┐
│ Target Host Filesystem (Backing Store: /var/lib/cred-fuse/store)                │
└────────────────────────────────────────┬────────────────────────────────────────┘
                                         │
                                         ▼
                      ┌──────────────────────────────────────┐
                      │      mount.cred-fuse (FUSE Daemon)   │
                      │  • Supervisor / Worker Process Split │
                      │  • TPM2_ECDH_ZGen unwrap             │
                      │  • Page-locked session buffers       │
                      └──────────────────┬───────────────────┘
                                         │
                                         ▼
                      ┌──────────────────────────────────────┐
                      │    Virtual Mountpoint (/credentials) │
                      │  • Direct I/O (no page cache)        │
                      │  • Zero-copy read() from mlock       │
                      │  • Instant OPENSSL_cleanse on close  │
                      └──────────────────────────────────────┘
```

The codebase builds three primary binaries:
1. **`mount.cred-fuse`**: The privileged daemon providing the virtual filesystem.
2. **`cred-encrypt`**: Multi-recipient encryption CLI (runs on operator machines or CI/CD pipelines).
3. **`cred-decrypt`**: One-off decryption and TPM key provisioning CLI tool (`--setup`).

---

## 2. Process & Privilege Model (Supervisor vs. Worker)

To minimize the attack surface of the long-running daemon handling cryptographic material, `mount.cred-fuse` splits execution into two isolated processes immediately after mounting the FUSE filesystem:

```
[mount.cred-fuse (Root Entry)]
       │
       ├─ Sanitizes environment (clears LD_*, IFS, PATH)
       ├─ Locks core dumps (PR_SET_DUMPABLE=0, RLIMIT_CORE=0)
       ├─ Validates TPM key & health
       ├─ Mounts FUSE session at target mountpoint
       │
       ▼ fork()
┌────────────────────────────────────────┬────────────────────────────────────────┐
│ SUPERVISOR PROCESS (Parent)            │ WORKER PROCESS (Child)                 │
├────────────────────────────────────────┼────────────────────────────────────────┤
│ • Retains Root UID                     │ • Drops UID/GID to 'cred-fuse' (nobody)│
│ • Drops capabilities to:               │ • Supplementary group: 'tss' (/dev/tpm)│
│     CAP_SYS_ADMIN (for unmount)        │ • Drops capabilities to:               │
│     CAP_AUDIT_CONTROL (for audit rules)│     CAP_DAC_READ_SEARCH (read backing) │
│ • No FUSE request handling             │     CAP_AUDIT_WRITE (log audit events) │
│ • No cryptographic material in memory  │ • Enforces PR_SET_NO_NEW_PRIVS         │
│ • Installs kernel audit watch rules    │ • Sets SECBIT_NOROOT & LOCKED          │
│ • Forwards SIGTERM/SIGINT/SIGHUP to child│ • Enforces mlockall(MCL_CURRENT|FUTURE)│
│ • Waits on worker exit                 │ • Runs lowlevel FUSE event loop        │
│ • Performs clean unmount on exit       │ • PR_SET_PDEATHSIG(SIGTERM) to parent  │
└────────────────────────────────────────┴────────────────────────────────────────┘
```

### Privilege Separation Guarantees
* The worker process **cannot write to root-owned files** or modify system mount namespaces.
* The supervisor process **never has access to decrypted plaintext or TPM session keys**.
* If the supervisor dies, the worker immediately receives `SIGTERM` via `PR_SET_PDEATHSIG`.
* If the worker crashes or terminates, the supervisor removes kernel audit rules and unmounts the FUSE mountpoint cleanly.

---

## 3. Subsystem Decomposition

The source code (`src/`) is decomposed into modular layers with strict separation of concerns:

```
┌─────────────────────────────────────────────────────────────────┐
│                     FUSE Low-Level Layer                        │
│                   (src/main.c: cred_ll_*)                       │
└──────────────┬───────────────────┬───────────────────┬──────────┘
               │                   │                   │
               ▼                   ▼                   ▼
┌──────────────────────┐  ┌─────────────────┐  ┌──────────────────┐
│ Backing Store Layer  │  │ Inode Table     │  │ Credential       │
│ (backing_store.c)    │  │ (inode.c)       │  │ Session Manager  │
│ • Path traversal     │  │ • ino <-> path  │  │ (cred_session.c) │
│ • openat2 / O_NOFOLLOW│  │ • dev/ino check │  │ • Per-UID quotas │
│ • Virtual stat / size│  │ • Generation cnt│  │ • mlock buffer   │
└──────────────┬───────┘  └─────────────────┘  └────────┬─────────┘
               │                                        │
               ▼                                        ▼
┌─────────────────────────────────────────────────────────────────┐
│                    Cryptographic Envelope Layer                 │
│                 (envelope.c, envelope_v3.c, pubkey.c)           │
│ • Envelope Inspector (CRED_ENV v3 header parsing & size check)  │
│ • AES-256-KW unwrapping (RFC 3394)                              │
│ • HKDF-SHA256 key derivation                                    │
│ • AES-256-GCM payload decrypt (Authenticated with Path & Mode)  │
└────────────────────────────────┬────────────────────────────────┘
                                 │
                                 ▼
┌─────────────────────────────────────────────────────────────────┐
│                    Hardware TPM 2.0 Adapter                     │
│                        (tpm_esys.c)                             │
│ • TSS2 ESYS abstraction                                         │
│ • Persistent ECC NIST P-256 handle management                   │
│ • TPM2_ECDH_ZGen (Hardware point multiplication)                │
│ • Transport session parameter encryption (bus sniffing defence) │
└─────────────────────────────────────────────────────────────────┘
```

### Module Responsibilities

1. **`src/main.c`**: Daemon initialization, supervisor/worker process lifecycle, capability bounding, and FUSE lowlevel callback implementations (`lookup`, `getattr`, `open`, `read`, `release`, `readdir`, `getxattr`, `forget`).
2. **`src/backing_store.c`**: Secure directory navigation of the ciphertext root. Uses `openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`, extracts envelope metadata to populate synthetic `struct stat` entries (virtual file sizes matching plaintext size), and filters file names.
3. **`src/inode.c`**: Thread-safe bidirectionally indexed inode-to-path registry. Binds backing filesystem device and inode numbers `(st_dev, st_ino)` to virtual FUSE inodes to prevent inode-swap/replacement attacks.
4. **`src/cred_session.c`**: Manages active plaintext sessions. Enforces strict per-UID open-file quotas (`MAX_SYSTEM_UID = 1000`), binds plaintext in page-locked buffers (`secure_mem`), and converts session handles to FUSE file handles (`fi->fh`).
5. **`src/secure_mem.c`**: Primitives for locked memory allocation (`malloc_mlock` / `free_munlock`) and explicit memory wiping via `OPENSSL_cleanse`.
6. **`src/envelope.c` & `src/envelope_v3.c`**: Versioned cryptographic envelope implementation. Inspects headers without decrypting, derives plaintext sizes, verifies AAD (path and octal mode), and performs multi-recipient key unwrapping.
7. **`src/tpm_esys.c`**: Interfaces with the system TPM 2.0 via `libtss2-esys`. Performs `TPM2_ECDH_ZGen` to compute shared secrets from ephemeral curve points without private key exposure.
8. **`src/audit.c`**: Linux kernel audit netlink connector. Installs kernel audit watch rules on the backing directory and logs rate-limited security authorization events.
9. **`src/pubkey.c`**: OpenSSL cryptographic helpers for ECC NIST P-256 public key serialization, validation, and SHA-256 fingerprinting.

---

## 4. Core Lifecycles & Data Flows

### A. Virtual Credential Read Lifecycle (FUSE `open` $\rightarrow$ `read` $\rightarrow$ `release`)

```
User Process              FUSE Worker Thread             Backing Store & TPM
    │                             │                               │
    ├── open("/credentials/db") ─►│                               │
    │                             ├── backing_store_read_envelope │
    │                             │   ├── openat2(RESOLVE_BENEATH)│
    │                             │   └── check_inode_identity    │
    │                             │                               │
    │                             ├── cred_session_acquire        │
    │                             │   ├── Check UID quota (<limit)│
    │                             │   ├── envelope_v3_decrypt     │
    │                             │   │   ├── Match key_id        │
    │                             │   │   ├── TPM2_ECDH_ZGen ────►│ Hardware TPM
    │                             │   │   │◄── Shared Z (ECDH) ───┘ (Private key safe)
    │                             │   │   ├── HKDF-SHA256(Z) -> KEK
    │                             │   │   ├── AES-KW-Unwrap(KEK) -> FileKey
    │                             │   │   └── AES-GCM-Decrypt(FileKey, AAD=[path+mode])
    │                             │   └── Allocate mlock buffer   │
    │                             │                               │
    │◄── Return fd ───────────────┼── fi->fh = session, direct_io=1
    │                             │                               │
    ├── read(fd, buf, size) ─────►│                               │
    │                             ├── cred_session_read           │
    │                             │   └── Zero-copy slice from    │
    │                             │       locked session memory   │
    │◄── Plaintext Bytes ─────────┤                               │
    │                             │                               │
    ├── close(fd) ───────────────►│                               │
    │                             ├── cred_ll_release             │
    │                             │   ├── OPENSSL_cleanse(buffer) │
    │                             │   ├── free_munlock(buffer)    │
    │                             │   └── Reclaim UID quota slot  │
    │◄── Success (0) ─────────────┘                               │
```

### B. Envelope Inspection (Synthetic `stat` & `readdir`)
A critical property of `cred-fuse` is that `ls -l /credentials` and `stat()` return the **decrypted size** of files without invoking the hardware TPM:
1. `backing_store_lookup` reads only the fixed-size envelope header (50 bytes + 136 bytes per recipient).
2. The envelope inspector reads the authenticated `ciphertext_len` field from the header.
3. Because AES-256-GCM ciphertext length equals plaintext length, `st.st_size = ciphertext_len`.
4. Permissions (`st_mode`) are populated directly from the authenticated mode in the envelope header, forced to read-only (`mode & ~0222`).

---

## 5. Cryptographic Format (CRED_ENV v3)

CRED_ENV v3 supports multi-recipient encryption using pure ECC NIST P-256 and standard cryptographic primitives:

```
+-------------------------------------------------------------------------+
| Common Header (16 bytes)                                                |
|  - magic: "CRED_ENV" (8 bytes)                                          |
|  - version: uint64_t = 3 (big-endian)                                   |
+-------------------------------------------------------------------------+
| Version 3 Header Extension (34 bytes)                                   |
|  - recipient_count: uint16_t (1 .. 256)                                 |
|  - ciphertext_len: uint32_t (big-endian)                                |
|  - iv: 12 bytes (AES-GCM initialization vector)                         |
|  - tag: 16 bytes (AES-GCM authentication tag)                           |
+-------------------------------------------------------------------------+
| Recipient Descriptors (recipient_count * 136 bytes)                     |
|  [Recipient 0]                                                          |
|    - key_id: 32 bytes (SHA-256 of recipient's uncompressed public key)  |
|    - ephemeral_pubkey: 64 bytes (Uncompressed curve point X || Y)       |
|    - wrapped_secret: 40 bytes (AES-256-KW RFC 3394 of 32-byte secret)   |
|  [Recipient 1] ...                                                      |
+-------------------------------------------------------------------------+
| Ciphertext Payload (ciphertext_len bytes)                               |
|  - AES-256-GCM encrypted credential body                                |
|  - Additional Authenticated Data (AAD):                                 |
|      AAD = normalized_relative_path || ":" || octal_mode_string         |
|      Example: "services/db.pass:0400"                                   |
+-------------------------------------------------------------------------+
```

### Cryptographic Properties
* **Path & Mode Binding**: Renaming the file, moving it to another directory, or changing its file permissions in the backing store breaks AAD verification during `AES-256-GCM` decryption. Decryption fails closed (`-EACCES`).
* **Hardware Key Confidentiality**: The TPM persistent key never leaves the hardware. The TPM only computes `Z = eph_pubkey * tpm_privkey`. HKDF and AES-KW unwrap the payload key inside host RAM.
* **Bus Sniffing Resistance**: The ESYS TPM session uses transport session encryption (`TPM2_SE_HMAC` with parameter encryption) to protect `Z` across the physical SPI/I2C/LPC TPM bus.

---

## 6. Architectural Invariants & Security Boundaries

When modifying or extending `cred-fuse`, the following invariants **must never be compromised**:

| Area | Invariant Rule | Enforcement Mechanism |
| :--- | :--- | :--- |
| **Memory Security** | Plaintext must never touch swap or disk | Worker mandates `mlockall(MCL_CURRENT \| MCL_FUTURE)` at startup; exits if impossible. Sessions use `secure_mem_alloc`. |
| **Memory Sanitization** | Plaintext must be wiped immediately upon close | `cred_session_release()` invokes `OPENSSL_cleanse()` on the entire buffer before `free_munlock()`. |
| **Page Cache** | Kernel page cache must never store plaintext | FUSE `open()` sets `fi->direct_io = 1`. Read operations reply with `fuse_reply_buf` directly from locked RAM. |
| **Core Dumps** | Processes must not dump memory under any signal | Daemon sets `PR_SET_DUMPABLE = 0` and sets `RLIMIT_CORE = 0` before handling any credentials. |
| **Backing Traversal** | Daemon must not follow symlinks outside source root | Backing store file descriptors are opened via `openat2` with `RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS`. |
| **DAC Isolation** | Worker must not run with root permissions | Worker drops to `cred-fuse` / `nobody`, keeps only `CAP_DAC_READ_SEARCH` and `CAP_AUDIT_WRITE`, sets `PR_SET_NO_NEW_PRIVS`. |
| **ACL Integrity** | Unauthenticated POSIX ACLs must not override DAC | `cred_ll_getxattr` returns `ENODATA` for `system.posix_acl_*`, allowing only `security.*` attributes. |
| **DoS Prevention** | Single UID cannot monopolize locked memory | `cred_session_mgr` enforces `max_open_files` quota per caller UID (ADR-0008). |
| **TPM Load Defense** | Hardware TPM must not be overwhelmed by threads | FUSE thread pool defaults to 5 worker threads (`max_threads`), warning if configured > 10. |
| **File Identity** | Backing files cannot be swapped while open | `inode.c` records `(st_dev, st_ino)` on lookup and re-validates identity on every `open()` (ADR-0004). |

---

## 7. Concurrency & Threading Model

* **FUSE Event Loop**: `mount.cred-fuse` uses `fuse_session_loop_mt` (multi-threaded lowlevel FUSE event loop).
* **TPM Hardware Serialization**: The TPM adapter (`tpm_esys.c`) serializes hardware TPM operations via an internal mutex. Because TPM crypto is only invoked during `open()`, steady-state `read()` calls run fully concurrently across threads with zero lock contention.
* **Session Lifetime**: Once opened, a `cred_session_t` is immutable and bound to `fi->fh`. Concurrent `read()` calls on the same file descriptor can read simultaneously without copying.
* **Inode Table**: Inode lookups and generational identity checks are protected by a dedicated mutex in `src/inode.c`.

---

## 8. Contributor & Agent Guidelines

When writing code or asking an AI agent to implement features:
1. **Never allocate credential memory with `malloc()`**: Always use `malloc_mlock()` or the `cred_session_acquire()` lifecycle.
2. **Never expose plaintext outside `cred_session`**: Decrypted data must never be passed to logging, error reporting, or temporary heap strings.
3. **Keep `src/main.c` minimal**: Filesystem routing logic belongs in `backing_store.c`, cryptographic parsing belongs in `envelope_v3.c`, and session state belongs in `cred_session.c`.
4. **Preserve fail-closed error semantics**: Any integrity failure (bad AAD, mismatched inode generation, quota exceeded, TPM lockout) must fail with a clean error code (`EACCES`, `EPERM`, `EMFILE`) and record an audit log event via `audit_log_auth_failure`.
5. **Always add/update ADRs for architectural shifts**: Any change to envelope format, capability sets, or memory isolation models requires a new ADR in `docs/adr/`.
