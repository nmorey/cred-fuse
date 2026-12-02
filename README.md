# cred-fuse

`cred-fuse` is a read-only FUSE filesystem and accompanying CLI toolset (`mount.cred-fuse`, `cred-encrypt`, `cred-decrypt`) for managing TPM-bound credentials.

Credentials stored in an encrypted backing directory are dynamically decrypted on-demand into memory when opened by authorized services, and securely wiped on close. Envelopes are cryptographically bound to the target host's hardware TPM 2.0 key, their relative mount path, and their file permissions.

## Key Concepts

- **Hardware-bound confidentiality**: Credentials are encrypted to persistent ECC NIST P-256 keys provisioned inside the host's TPM 2.0. Backup archives or stolen drives cannot be decrypted without access to the hardware TPM.
- **Multi-recipient support (CRED_ENV v3)**: A credential can be encrypted once for multiple target hosts. Each host unwraps the shared secret using its own TPM key, avoiding duplicate files across clusters.
- **Cryptographic path & permission binding (AAD)**: The relative path and octal permissions mode are authenticated in the envelope. Moving, renaming, or modifying permissions on a file causes decryption to fail.
- **Dynamic size derivation**: File sizes are derived directly from envelope headers without needing external metadata or extended attributes.

---

## Intended Architecture & Deployment Workflow

`cred-fuse` is designed for automated GitOps and server configuration workflows where credentials must be stored and distributed via version control without exposing raw secrets in repositories or backup images.

```text
[Management Station]
  Operator master secrets (GPG / Password Manager)
          │
          │ gpg -d secret.gpg | cred-encrypt -k web1.pem -k web2.pem -p "web.key" -m 0400
          ▼
[Git Repository] (Untrusted Transport)
  Encrypted envelopes committed alongside infrastructure code (*.cred)
          │
          │ git pull / rsync deployment
          ▼
[Target Servers]
  Backing Store (/var/lib/cred-fuse/store/*.cred)
          │
          │ mount.cred-fuse (Hardware TPM 2.0 unwrap into memory)
          ▼
[Mounted Path] (/credentials/web.key)
          │
          ├── Nginx / Native Daemons (ssl_certificate_key /credentials/web.key)
          ├── Podman / Docker (-v /credentials/db.pass:/run/secrets/db.pass:ro)
          │
          ▼
[Cold Server Backups] (Untrusted Storage)
  Resting files on disk remain hardware-bound envelopes.
  Backups can be copied to S3, NAS, or offsite without credential leak.
```

### End-to-End Workflow

1. **Operator Workstation (Secret Authoring)**:
   Master secrets are stored in a personal password manager or GPG-encrypted archive. When preparing deployment files, the operator decrypts the secret in memory and pipes it directly into `cred-encrypt`, targeting the public keys of all destination servers:
   ```bash
   gpg -d master_secrets/db_password.gpg | \
     cred-encrypt \
       -k keys/web1_tpm.pem \
       -k keys/web2_tpm.pem \
       -p "services/db.pass" -m 0400 \
       -o repo/credentials/services/db.pass
   ```

2. **Git Repository (Untrusted Transport)**:
   Because the resulting CRED_ENV v3 files are bound to the specific hardware TPMs of `web1` and `web2`, they can be safely committed to standard Git repositories (public or private) alongside Ansible playbooks or deployment manifests without risk of credential exposure.

3. **Target Server Deployment & Mount**:
   On each server, the repository is pulled to the backing store directory (e.g. `/var/lib/cred-fuse/store`). `mount.cred-fuse` runs as a systemd service, validating the local TPM identity and mounting the decrypted filesystem:
   ```bash
   mount.cred-fuse /var/lib/cred-fuse/store /credentials \
     -o ro,default_permissions,tpm_handle=0x81010002,tpm_pubkey=/etc/cred-fuse/tpm_pubkey.pem
   ```

4. **Runtime Service Consumption**:
   Applications consume decrypted credentials directly from `/credentials` via standard POSIX paths:
   - **Native Daemons**: In application configs, point directly to the mount:
     ```nginx
     ssl_certificate_key /credentials/tls/web.key;
     ```
   - **Containers (Podman / Docker)**: Pass credentials using standard read-only bind mounts:
     ```bash
     podman run -d --name app \
       -v /credentials/services/db.pass:/run/secrets/db.pass:ro \
       my-app-image
     ```

5. **Safe Cold Backups & Volume Snapshots**:
   Because plaintext secrets exist only in memory while a file descriptor is open, the entire server disk, VM image, or backing store can be snapshotted or backed up (e.g., Borg, Restic, VM snapshots) to untrusted NAS or off-site cloud storage without risking credential leakage. The backup contains only hardware-bound ciphertext that cannot be decrypted without the physical host's TPM.

### Comparison with `systemd-creds`

Modern systemd versions provide `systemd-creds` for TPM-based credentials. While effective in tightly coupled systemd environments, `cred-fuse` addresses different operational trade-offs:

- **Integration with Scripts and Containers**: `systemd-creds` is tied to systemd service definitions (`SetCredentialEncrypted=`) and cannot be easily consumed by Docker/Podman containers or arbitrary automation scripts. With `cred-fuse`, services and containers simply read from a standard filesystem path (`/credentials/...`), or invoke `cred-decrypt` directly within deployment scripts.
- **Firmware & Kernel Update Stability**: By default, `systemd-creds` ties encryption to PCR boot measurements (e.g. PCR 7/11). A BIOS/UEFI firmware update, shim update, or sometimes a routine kernel update changes PCR values and breaks credential unsealing until files are re-encrypted. `cred-fuse` uses a persistent hardware TPM key independent of PCR boot state, surviving firmware and OS upgrades without manual intervention.
- **Threat Model Scope**: When configured with PCR policies, `systemd-creds` can resist whole-machine physical theft. In contrast, `cred-fuse` explicitly focuses on **backup security and deployment confidentiality** (protecting against stolen drives, leaked backup archives, and untrusted Git transport). An attacker with physical possession of the running hardware who boots into the host OS can decrypt `cred-fuse` credentials.

---

## TPM 2.0 Key Provisioning

Before mounting or decrypting, provision an ECC NIST P-256 persistent decryption key in the host's TPM 2.0.

### Recommended: Automated Provisioning (`cred-decrypt --setup`)

`cred-decrypt --setup` automatically generates a Primary Storage Root Key, creates an unrestricted ECC NIST P-256 decryption key inside the TPM hardware, persists it to handle `0x81010002`, and exports the PEM public key atomically. Sensitive key material never leaves the TPM or enters the filesystem.

```bash
# Provision the TPM key and export the public key (default handle: 0x81010002)
sudo cred-decrypt --setup -o /etc/cred-fuse/tpm_pubkey.pem

# If already provisioned, it safely re-exports the public key if needed:
sudo cred-decrypt --setup -o /tmp/recovered_pubkey.pem
```

Safety rules enforced by `--setup`:
- **Never evicts existing keys**: If the handle is occupied by an incompatible object (e.g. legacy RSA or restricted key), `cred-decrypt` refuses to alter the TPM and prints the manual `tpm2_evictcontrol` command for an administrator to run.
- **Overwrite protection**: If the target output file exists and differs from the key in the TPM, `cred-decrypt` refuses to overwrite it.
- **Idempotent**: Re-running `--setup` with matching files succeeds with exit code 0.

### Alternative: Manual Provisioning using `tpm2-tools`

If provisioning manually or managing custom hierarchy authorizations:

```bash
# 1. Create a primary context under the owner hierarchy
tpm2_createprimary -c primary.ctx

# 2. Create the ECC NIST P-256 decryption key
tpm2_create -C primary.ctx -G ecc256 \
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
Decrypts an envelope directly using the local host's hardware TPM key, inspects envelope metadata offline, or provisions/exports TPM keys.

```bash
# Provision persistent TPM key (or re-export public key if already set up)
sudo cred-decrypt --setup -o /etc/cred-fuse/tpm_pubkey.pem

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
- `tcti=<spec>`: (Optional) TCTI backend string, e.g. `device:/dev/tpmrm0` (default: `device:/dev/tpmrm0`).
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

## Architecture & Design

For an in-depth breakdown of daemon architecture, process isolation (Supervisor vs. Worker), memory locking invariants, and multi-recipient cryptography, see:

- [**System Architecture Guide**](docs/ARCHITECTURE.md): Component topology, request lifecycles, and security boundaries.
- [**Architecture Decision Records (ADRs)**](docs/adr/): Design rationale and trade-offs for key decisions.

---

## Building & Testing

### Dependencies
- Linux kernel >= 5.15
- FUSE 3 (`fuse3`, `libfuse3`)
- OpenSSL >= 3.0 (`libcrypto`)
- TPM2 TSS software stack (`libtss2-esys`, `libtss2-mu`, `libtss2-rc`, `libtss2-tctildr`, `libtss2-tcti-device`)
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
