# cred-fuse

A read-only FUSE filesystem and CLI toolset for decrypting TPM 2.0-bound credentials on demand into locked memory.

## Language

**Credential**:
An authenticated, encrypted secret payload stored on disk and dynamically decrypted into locked RAM on demand.
_Avoid_: Secret, token, key file

**Envelope**:
The authenticated binary container (`CRED_ENV`) encapsulating an encrypted credential alongside its TPM-wrapped ephemeral key, initialization vector, and authentication tag.
_Avoid_: Packet, wrapper, container

**Envelope Header**:
The binary header (`struct cred_env_hdr`) prefixing an envelope, comprising a 16-byte common prefix (`struct cred_env_commonhdr`) and version-specific cryptographic metadata.
_Avoid_: File header, metadata prefix

**Backing Store**:
The underlying regular filesystem directory containing encrypted credential files presented by the FUSE mount.
_Avoid_: Source directory, encrypted store

**Plaintext Size**:
The unencrypted byte length of a credential, computed by subtracting the envelope overhead from the backing store file size.
_Avoid_: Decrypted length, payload size

**Envelope Inspector**:
The version-dispatched module component that parses envelope headers, validates structural integrity, and extracts typed payload references.
_Avoid_: Header validator, size extractor

**Secure Memory**:
Locked, non-dumpable in-memory buffers (`mlock`) holding sensitive cryptographic keys or decrypted plaintext secrets, guaranteed to be zeroized (`OPENSSL_cleanse`) immediately upon release.
_Avoid_: Protected RAM, safe heap

**TPM Adapter**:
The hardware abstraction module responsible for TPM 2.0 communication, persistent handle verification, transport auth session parameter encryption, and hardware ECDH key exchange (`Esys_ECDH_ZGen`).
_Avoid_: TPM driver, TPM manager, TPM service

**Recipient Descriptor**:
A fixed 136-byte entry in a multi-tenant envelope header (`struct cred_env_v3_recipient`) containing a 32-byte public key fingerprint, a 64-byte ephemeral ECC NIST P-256 public key, and a 40-byte AES-256-KW wrapped key encryption key.
_Avoid_: Recipient stanza, key slot, member packet
