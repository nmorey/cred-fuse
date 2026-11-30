# cred-fuse

`cred-fuse` is a read-only FUSE filesystem and accompanying CLI toolset (`mount.cred-fuse`, `cred-encrypt`, `cred-decrypt`) for managing TPM-bound credentials.

Credentials stored in an encrypted backing directory are dynamically decrypted on-demand into memory when opened by authorized services, and securely wiped on close. Envelopes are cryptographically bound to the target host's hardware TPM 2.0 key, their relative mount path, and their file permissions.

## Key Concepts

- **Hardware-bound confidentiality**: Credentials are encrypted to persistent ECC NIST P-256 keys provisioned inside the host's TPM 2.0. Backup archives or stolen drives cannot be decrypted without access to the hardware TPM.
- **Multi-recipient support (CRED_ENV v3)**: A credential can be encrypted once for multiple target hosts. Each host unwraps the shared secret using its own TPM key, avoiding duplicate files across clusters.
- **Cryptographic path & permission binding (AAD)**: The relative path and octal permissions mode are authenticated in the envelope. Moving, renaming, or modifying permissions on a file causes decryption to fail.
- **Dynamic size derivation**: File sizes are derived directly from envelope headers without needing external metadata or extended attributes.

---

## TPM 2.0 Key Provisioning

Before mounting or decrypting, provision an ECC NIST P-256 persistent decryption key in the host's TPM 2.0 using `tpm2-tools`:

```bash
# 1. Create a primary context under the owner hierarchy
tpm2_createprimary -c primary.ctx

# 2. Create the ECC NIST P-256 decryption key
tpm2_create -C primary.ctx -G ecc256:nist_p256 \
  -a 'decrypt|fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda' \
  -u pub.key -r priv.key

# 3. Load the key and make it persistent at handle 0x81010002
tpm2_load -C primary.ctx -u pub.key -r priv.key -c key.ctx
tpm2_evictcontrol -c key.ctx 0x81010002
rm -f key.ctx primary.ctx priv.key

# 4. Export the public key in PEM format (used for encryption and pinning)
tpm2_readpublic -c 0x81010002 -f pem -o /etc/cred-fuse/tpm_pubkey.pem
```

---

## CLI Tools

### 1. `cred-encrypt`
Encrypts plaintext into a CRED_ENV v3 envelope using one or more recipient public keys (PEM or TSS2 `TPM2B_PUBLIC`). This runs completely offline without needing TPM access.

```bash
# Encrypt a secret for a single host
cred-encrypt -k /path/to/hostA_pubkey.pem -p "services/db.cred" -m 0400 -i secret.txt -o /store/services/db.cred

# Encrypt for multiple hosts in a cluster
cred-encrypt \
  -k /keys/hostA_pubkey.pem \
  -k /keys/hostB_pubkey.pem \
  -k /keys/hostC_pubkey.pem \
  -p "cluster/token.cred" -m 0640 \
  -i token.txt -o /store/cluster/token.cred

# Standard input / pipeline
cat secret.txt | cred-encrypt -k pubkey.pem -p "api.key" -m 0400 > /store/api.key
```

### 2. `cred-decrypt`
Decrypts an envelope directly using the local host's hardware TPM key, or inspects envelope metadata offline.

```bash
# Inspect envelope header and recipient key IDs (offline, no TPM required)
cred-decrypt --inspect -i /store/services/db.cred

# Inspect and check if a specific public key is an authorized recipient
cred-decrypt --inspect -i /store/services/db.cred -k /path/to/my_pubkey.pem

# Decrypt directly via hardware TPM (break-glass / administrative use)
cred-decrypt -c 0x81010002 -k /path/to/my_pubkey.pem -p "services/db.cred" -m 0400 -i /store/services/db.cred
```

---

## Mounting (`mount.cred-fuse`)

### Command-line Mount

```bash
mount.cred-fuse <source_dir> <mountpoint> \
  -o ro,default_permissions,tpm_handle=0x81010002,tpm_pubkey=/etc/cred-fuse/tpm_pubkey.pem
```

Options:
- `ro,default_permissions`: Mandatory FUSE options enforcing read-only access and kernel VFS DAC checks.
- `tpm_handle=<hex>`: Persistent TPM 2.0 handle holding the ECC P-256 decryption key (e.g. `0x81010002`).
- `tpm_pubkey=<path>`: Pinned public key used to verify the TPM key identity on startup.
- `tcti=<spec>`: (Optional) TCTI backend string, e.g. `device:/dev/tpmrm0` or `tabrmd:bus_type=system` (default: `device:/dev/tpmrm0`).
- `max_open_files=<N>`: (Optional) Max concurrent open files per UID (default: `1024`, ceiling: `65536`).
- `max_file_size=<bytes>`: (Optional) Max plaintext credential size (default: `65536` bytes).

### Systemd Integration

An example hardened systemd mount unit is available in [`examples/credentials.mount`](examples/credentials.mount).

---

## Cryptographic Envelope Specification (CRED_ENV v3)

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

### Cryptographic Operations

1. **Secret Generation**: A fresh 32-byte `eph_secret` and 12-byte random `iv` are generated per envelope.
2. **Ephemeral ECDH**: For each recipient, a fresh P-256 keypair is generated to compute shared secret:
   ```text
   Z = ECDH(ephemeral_priv, recipient_pub)
   ```
3. **Recipient Digest**: Computed over all recipient key IDs and ephemeral curve points:
   ```text
   recips_digest = SHA-256( (key_id || ephemeral_pubkey) for all recipients )
   ```
4. **Canonical AAD**:
   ```text
   AAD = "CRED_ENV" || version || recipient_count || recips_digest || iv || ciphertext_len || rel_path:mode
   ```
5. **Key Wrapping**: For each recipient:
   ```text
   KEK = HKDF-SHA256(Z, salt=iv, info=SHA-256(AAD))
   wrapped_secret = AES-256-KW(KEK, eph_secret)
   ```
6. **Payload Encryption**:
   ```text
   aes_key = HKDF-SHA256(eph_secret, salt=iv, info="CRED_ENV_v3_AES256GCM")
   ciphertext = AES-256-GCM(aes_key, iv, tag, AAD, plaintext)
   ```

---

## Building & Testing

### Dependencies
- Linux kernel >= 5.15
- FUSE 3 (`fuse3`, `libfuse3`)
- OpenSSL >= 3.0 (`libcrypto`)
- TPM2 TSS software stack (`libtss2-esys`, `libtss2-mu`, `libtss2-rc`, `libtss2-tctildr`)
- Linux Audit (`audit-devel` / `libaudit`)

### Build Release
```bash
mkdir build && cd build
cmake ..
make -j$(nproc)
sudo make install
```

### Build & Run Tests (using swtpm)
```bash
mkdir build && cd build
cmake -DCRED_FUSE_INSECURE_TEST_BUILD=ON ..
make -j$(nproc)
ctest --output-on-failure
```
