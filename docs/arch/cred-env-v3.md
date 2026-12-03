# Cryptographic Envelope Specification (CRED_ENV v3)

This document specifies the binary format, key derivation schedule, and cryptographic operations for version 3 multi-recipient envelopes in `cred-fuse`.

Implementation: [`src/envelope_v3.c`](../../src/envelope_v3.c) and [`src/envelope.h`](../../src/envelope.h).

---

## 1. Binary Envelope Layout

All multi-byte numeric fields are encoded in **big-endian** (network byte order).

```text
+------------------------------------------------------------------------+
| Common Header (16 bytes)                                               |
|   magic: "CRED_ENV" (8B) | version: uint64 (8B, value = 3)             |
+------------------------------------------------------------------------+
| Fixed v3 Extension (34 bytes)                                          |
|   recipient_count: uint16 (2B) | ciphertext_len: uint32 (4B)           |
|   iv: 96-bit nonce (12B)       | tag: 128-bit AES-GCM tag (16B)        |
+------------------------------------------------------------------------+
| Recipient Descriptors (136 bytes each, count = recipient_count)        |
|   key_id: SHA-256 of recipient ECC public key point (32B)              |
|   ephemeral_pubkey: Fresh uncompressed P-256 curve point (64B)         |
|   wrapped_secret: AES-256-KW wrapped ephemeral secret (40B)            |
+------------------------------------------------------------------------+
| Payload Ciphertext (ciphertext_len bytes)                              |
|   AES-256-GCM encrypted credential payload                             |
+------------------------------------------------------------------------+
```

### Field Definitions

| Field | Size | Description |
| :--- | :--- | :--- |
| `magic` | 8 bytes | ASCII constant `"CRED_ENV"` (`0x43 52 45 44 5F 45 4E 56`). |
| `version` | 8 bytes | `uint64_t` in big-endian, value `3`. |
| `recipient_count` | 2 bytes | `uint16_t` in big-endian ($1 \le N \le 256$). |
| `ciphertext_len` | 4 bytes | `uint32_t` in big-endian, byte length of encrypted body. |
| `iv` | 12 bytes | AES-GCM 96-bit initialization vector/nonce. |
| `tag` | 16 bytes | AES-GCM 128-bit authentication tag. |
| `key_id` | 32 bytes | `SHA-256(recipient_pubkey.X \|\| recipient_pubkey.Y)`. Identifies target TPM key. |
| `ephemeral_pubkey`| 64 bytes | Uncompressed ECC NIST P-256 point ($X \parallel Y$, 32 bytes each). |
| `wrapped_secret` | 40 bytes | AES-256 Key Wrap (RFC 3394) of the 32-byte envelope secret. |
| `ciphertext` | Variable | Raw AES-256-GCM encrypted credential body ($L = \text{ciphertext\_len}$). |

Fixed header overhead: $50 + 136 \times \text{recipient\_count}$ bytes.

---

## 2. Encryption Pipeline (`cred-encrypt`)

The encryption pipeline runs offline without requiring hardware TPM access:

1. **Secret & Nonce Generation**:
   Generate a cryptographically secure 32-byte master secret (`eph_secret`) and a 12-byte random `iv`.
2. **Ephemeral Key Generation & ECDH**:
   For each recipient public key $R_i$:
   - Generate a fresh ephemeral ECC NIST P-256 keypair $(e_i, E_i)$.
   - Compute the shared ECDH point:
     $$Z_i = \text{ECDH}(e_i, R_i)$$
     where $Z_i$ is the 32-byte $X$-coordinate of the resulting curve point.
3. **Recipient Digest**:
   Compute a composite SHA-256 hash over all recipient descriptors:
   $$\text{recips\_digest} = \text{SHA-256}\left(\mathop{\Vert}_{i=0}^{N-1} (\text{key\_id}_i \parallel E_i)\right)$$
4. **Canonical Additional Authenticated Data (AAD)**:
   Construct the AAD string binding the envelope metadata, mount path, and DAC mode:
   $$\text{AAD} = \text{"CRED\_ENV"} \parallel \text{version} \parallel \text{recipient\_count} \parallel \text{recips\_digest} \parallel \text{iv} \parallel \text{ciphertext\_len} \parallel (\text{rel\_path} \mathbin{:} \text{octal\_mode})$$
   *Example AAD path suffix*: `services/db.pass:0400`
5. **Key Wrapping (per recipient)**:
   - Derive Key Encryption Key ($\text{KEK}_i$):
     $$\text{KEK}_i = \text{HKDF-SHA256}(Z_i, \text{salt}=\text{iv}, \text{info}=\text{SHA-256}(\text{AAD}))$$
   - Wrap `eph_secret` using RFC 3394 AES-256 Key Wrap:
     $$\text{wrapped\_secret}_i = \text{AES-256-KW}(\text{KEK}_i, \text{eph\_secret})$$
6. **Payload Encryption**:
   - Derive bulk payload key:
     $$\text{aes\_key} = \text{HKDF-SHA256}(\text{eph\_secret}, \text{salt}=\text{iv}, \text{info}=\text{"CRED\_ENV\_v3\_AES256GCM"})$$
   - Encrypt credential data:
     $$\text{ciphertext}, \text{tag} = \text{AES-256-GCM-Encrypt}(\text{aes\_key}, \text{iv}, \text{AAD}, \text{plaintext})$$

---

## 3. Decryption Pipeline (`mount.cred-fuse` & `cred-decrypt`)

When opening a credential on the target server:

1. **Recipient Match**:
   The host queries its persistent TPM key for its fingerprint:
   $$\text{host\_key\_id} = \text{SHA-256}(\text{tpm\_pubkey.X} \parallel \text{tpm\_pubkey.Y})$$
   The envelope recipient table is searched for matching `key_id`. If no match is found, decryption fails with `-EKEYREJECTED`.
2. **Hardware ECDH (`TPM2_ECDH_ZGen`)**:
   The matched recipient's `ephemeral_pubkey` ($E_i$) is submitted to the local TPM 2.0 via `TPM2_ECDH_ZGen`. The TPM calculates:
   $$Z = \text{TPM2\_ECDH\_ZGen}(\text{handle}, E_i)$$
   The TPM private key never leaves the secure hardware module.
3. **Key Unwrapping**:
   - Reconstruct $\text{AAD}$ from the local mount path, file permissions mode, and envelope headers.
   - Recompute $\text{recips\_digest}$ over all recipient entries.
   - Derive $\text{KEK} = \text{HKDF-SHA256}(Z, \text{salt}=\text{iv}, \text{info}=\text{SHA-256}(\text{AAD}))$.
   - Unwrap `eph_secret` via RFC 3394 AES-256-KW.
4. **Authenticated Decryption**:
   - Derive $\text{aes\_key} = \text{HKDF-SHA256}(\text{eph\_secret}, \text{salt}=\text{iv}, \text{info}=\text{"CRED\_ENV\_v3\_AES256GCM"})$.
   - Decrypt and verify $\text{ciphertext}$ with $\text{tag}$ and $\text{AAD}$.
   - If the file has been moved, renamed, or permissions altered, tag verification fails and returns `-EBADMSG` (mapped to `-EACCES` at the filesystem layer).
5. **Wipe & Release**:
   All intermediate keys (`Z`, `KEK`, `eph_secret`, `aes_key`) are wiped with `OPENSSL_cleanse()` immediately upon derivation.

---

## 4. Header Inspection (O(1) `stat` & `readdir`)

Because AES-256-GCM is a stream-cipher-based AEAD mode, $\text{plaintext\_len} \equiv \text{ciphertext\_len}$.

The `envelope_inspect_header` function reads only the leading $50 + (136 \times \text{recipient\_count})$ bytes to retrieve `ciphertext_len`. This allows `getattr()` and `readdir()` to populate accurate file sizes without executing hardware TPM operations.
