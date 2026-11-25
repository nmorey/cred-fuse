# Multi-Recipient / Multi-Tenant Public-Key Encryption for TPM 2.0 Hardware and cred-fuse

**Document Status:** Complete Research & Architectural Proposal  
**Date:** 2026-11-25  
**Target Systems:** Linux (kernel $\ge$ 5.15), TPM 2.0 (ISO/IEC 11889 / TCG Library Spec 1.59+), TSS2 ESYS/TCTI, OpenSSL 3.0+, FUSE 3  
**Audience:** Systems & Cryptography Engineers, Platform Engineers maintaining secure secret deployment pipelines  

---

## Table of Contents

1. [Executive Summary & Homelab Context](#1-executive-summary--homelab-context)
2. [Investigation of Native Multi-Party & Advanced Cryptographic Primitives](#2-investigation-of-native-multi-party--advanced-cryptographic-primitives)
   - [2.1 Attribute-Based Encryption (CP-ABE / KP-ABE)](#21-attribute-based-encryption-cp-abe--kp-abe)
   - [2.2 Proxy Re-Encryption (PRE)](#22-proxy-re-encryption-pre)
   - [2.3 Multi-Recipient Key Encapsulation (mKEM) and Public-Key Encryption (mPKE)](#23-multi-recipient-key-encapsulation-mkem-and-public-key-encryption-mpke)
   - [2.4 Threshold Cryptosystems (Shamir / Pedersen / FROST)](#24-threshold-cryptosystems-shamir--pedersen--frost)
   - [2.5 Comprehensive TPM 2.0 Hardware Capability Audit](#25-comprehensive-tpm-20-hardware-capability-audit)
3. [Industry Standards & Prior Art Analysis](#3-industry-standards--prior-art-analysis)
   - [3.1 RFC 5652: Cryptographic Message Syntax (CMS / PKCS #7)](#31-rfc-5652-cryptographic-message-syntax-cms--pkcs-7)
   - [3.2 RFC 4880 & RFC 9580: OpenPGP Message Format](#32-rfc-4880--rfc-9580-openpgp-message-format)
   - [3.3 Age Encryption Specification (FiloSottile)](#33-age-encryption-specification-filosottile)
   - [3.4 RFC 9180: Hybrid Public Key Encryption (HPKE) & MLS (RFC 9420)](#34-rfc-9180-hybrid-public-key-encryption-hpke--mls-rfc-9420)
   - [3.5 Comparative Analysis & Synthesis Matrix](#35-comparative-analysis--synthesis-matrix)
4. [Trade-Off Analysis: Envelope Multi-Wrapping vs. Native Schemes](#4-trade-off-analysis-envelope-multi-wrapping-vs-native-schemes)
   - [4.1 Storage and Bandwidth Scaling](#41-storage-and-bandwidth-scaling)
   - [4.2 Cryptographic Metadata Binding (AAD) & Tamper Resistance](#42-cryptographic-metadata-binding-aad--tamper-resistance)
   - [4.3 Key Commitment & AEAD Security Considerations](#43-key-commitment--aead-security-considerations)
   - [4.4 Hardware Command Mapping: Esys_RSA_Decrypt vs. Esys_ECDH_ZGen](#44-hardware-command-mapping-esys_rsa_decrypt-vs-esys_ecdh_zgen)
5. [Concrete Design Proposal: CRED_ENV v3 Multi-Recipient Format](#5-concrete-design-proposal-cred_env-v3-multi-recipient-format)
   - [5.1 Binary Header Specification](#51-binary-header-specification)
   - [5.2 Recipient Descriptor Layout](#52-recipient-descriptor-layout)
   - [5.3 Canonical AAD Construction & Two-Tier Binding](#53-canonical-aad-construction--two-tier-binding)
   - [5.4 Mathematical Plaintext Overhead & Inspection Math](#54-mathematical-plaintext-overhead--inspection-math)
6. [Systems C Implementation Architecture for cred-fuse](#6-systems-c-implementation-architecture-for-cred-fuse)
   - [6.1 Envelope Inspection (`inspect_envelope_v3`)](#61-envelope-inspection-inspect_envelope_v3)
   - [6.2 Decryption & Recipient Matching Flow (`decrypt_envelope_v3`)](#62-decryption--recipient-matching-flow-decrypt_envelope_v3)
   - [6.3 Encryption CLI Flow (`cred-encrypt`)](#63-encryption-cli-flow-cred-encrypt)
   - [6.4 Failure Modes, Error Propagation, and Defense-in-Depth](#64-failure-modes-error-propagation-and-defense-in-depth)
7. [Conclusion & Recommendations](#7-conclusion--recommendations)
8. [Primary Sources & References](#8-primary-sources--references)

---

## 1. Executive Summary & Homelab Context

### 1.1 The Operational Problem

In the user's homelab infrastructure, credentials (API tokens, TLS private keys, database passwords, configuration files) are deployed using a GitOps pipeline:
1. Master credentials are encrypted using OpenPGP (GPG) and committed to a central Git repository alongside a YAML deployment manifest.
2. The manifest associates each credential with one or more target servers, mounting paths, and POSIX permission modes (e.g., `rel_path: certs/web.key`, `mode: 0400`, `targets: [host1, host2, host3]`).
3. An administrative deployment runner decrypts the GPG payload into memory and invokes `cred-encrypt` separately for each target host, passing that host's public key (PEM or TSS2 `TPM2B_PUBLIC`).
4. Currently, under `CRED_ENV` v1 and v2, this produces $N$ independent encrypted files for $N$ hosts. Each file contains its own RSA-wrapped ephemeral secret and its own duplicate copy of the AES-256-GCM ciphertext.

### 1.2 Limitations of Per-Host Envelope Duplication

| Dimension | Current Architecture (v1/v2 Per-Host Files) | Operational Bottleneck |
| :--- | :--- | :--- |
| **Storage & Git Churn** | Multiplied $N$-fold ($N \times S_{ct}$). Storing a 500 KB credential across 10 hosts consumes 5 MB of Git blob space per rotation. | Git repository bloat, large diffs, slow clones. |
| **Drift Risk** | Each server has a distinct file. Partial deployment failures cause different servers to run with diverging credential versions. | Configuration drift and desynchronized service clusters. |
| **Deploy Compute** | $N$ separate symmetric and asymmetric encryptions executed by the deploy runner. | Linear CPU scaling; slow deployment passes over large clusters. |
| **Distribution Simplicity**| The deployment script must selectively distribute host-specific files to host-specific directories. | Complex directory trees (`store/host1/...`, `store/host2/...`) or custom deployment scripts. |

### 1.3 The Objective: CRED_ENV v3

The objective of `CRED_ENV` v3 is to enable **multi-tenant / multi-recipient envelope encryption**:
- Encrypt a credential **once** such that a designated subset of servers ($1 \le N \le 256$) selected at encryption time can each decrypt it using their own local hardware TPM 2.0 key.
- The ciphertext body is stored **exactly once** ($O(1)$ body overhead).
- The header contains an array of recipient descriptors ($O(N)$ header overhead), each mapping a host's TPM key identity to an independently wrapped copy of a single ephemeral symmetric key.
- Each server running `mount.cred-fuse` matches its own pinned TPM key, unwraps the single ephemeral secret via hardware `TPM2_RSA_Decrypt`, derives the symmetric key, and decrypts the shared payload.
- Cryptographic metadata binding (AAD) guarantees that tampering with the recipient list, the target path, or the octal mode invalidates the authentication tag.

---

## 2. Investigation of Native Multi-Party & Advanced Cryptographic Primitives

A central research question is whether advanced "native" multi-party cryptographic primitives can eliminate the $O(N)$ header overhead entirely—producing a single constant-size ciphertext decryptable by multiple distinct private keys—and whether commodity TPM 2.0 hardware can natively participate in such schemes.

### 2.1 Attribute-Based Encryption (CP-ABE / KP-ABE)

#### Mathematical Foundations
Attribute-Based Encryption (ABE) was introduced by Sahai and Waters (2005) as Fuzzy Identity-Based Encryption and formalized into:
- **KP-ABE (Key-Policy ABE)** (Goyal, Pandey, Sahai, Waters, 2006): Ciphertexts are tagged with a set of attributes; private keys are associated with access structures (trees / formulas).
- **CP-ABE (Ciphertext-Policy ABE)** (Bethencourt, Sahai, Waters, 2007): Ciphertexts are encrypted under an explicit access policy (e.g., `"role:webserver AND (env:prod OR env:staging)"`); private keys are associated with attribute sets.

In CP-ABE (Waters 2011, BSW07), encryption and decryption rely on **Type-3 asymmetric bilinear pairings**:
$$e: \mathbb{G}_1 \times \mathbb{G}_2 \to \mathbb{G}_T$$
where $\mathbb{G}_1, \mathbb{G}_2$ are elliptic curve groups of prime order $p$, and $\mathbb{G}_T$ is a target multiplicative group. Decryption requires evaluating one or more pairings:
$$m = \frac{e(C_0, D)}{\prod_{i \in S} e(C_i, D_i)^{\omega_i}}$$
where $C_i \in \mathbb{G}_1, \mathbb{G}_2$ are ciphertext components, $D, D_i$ are components of the user's private key, and $\omega_i$ are Lagrange coefficients reconstructed via Linear Secret Sharing Schemes (LSSS).

#### TPM 2.0 Feasibility Assessment
1. **Pairing Support:** Commodity TPM 2.0 chips conform to ISO/IEC 11889:2015 and TCG TPM 2.0 Library Specification. The TCG Algorithm Registry (Table 9) defines supported curves: NIST P-256, P-384, P-521, Brainpool P256r1/P384r1/P512r1, and SM2. **None of these curves are pairing-friendly** (such as BN254 or BLS12-381).
2. **Missing Primitives:** TPM 2.0 provides no command for computing Weil, Tate, or Optimal Ate pairings ($e(P, Q)$), nor does it expose group operations in $\mathbb{G}_T$.
3. **Key Structures:** TPM 2.0 object definitions (`TPMT_PUBLIC`, `TPMT_SENSITIVE` in Part 2, Section 12) strictly constrain asymmetric keys to standard RSA or Weierstrass ECC curves. An ABE private key consisting of a dynamic vector of group elements cannot be ingested, created, or shielded by a TPM.
4. **Verdict:** **Completely infeasible** on standard TPM 2.0 hardware.

### 2.2 Proxy Re-Encryption (PRE)

#### Mathematical Foundations
Proxy Re-Encryption (Blaze, Bleumer, Strauss, 1998 [BBS98]; Ateniese, Fu, Green, Hohenberger, 2005/2006 [AFGH]) allows a semi-trusted third party (the proxy) to translate a ciphertext encrypted under Alice's public key $pk_A$ into a ciphertext decryptable by Bob's private key $sk_B$, without learning the underlying plaintext.

In BBS98 (bidirectional ElGamal):
$$rk_{A \to B} = sk_B / sk_A \pmod q$$
The proxy computes:
$$C' = (g^r, (g^r)^{rk_{A \to B}} \cdot m) = (g^r, g^{r \cdot sk_B} \cdot m)$$

In modern unidirectional pairing-based PRE (AFGH06):
$$rk_{A \to B} = g_1^{sk_B / sk_A} \in \mathbb{G}_1$$
The proxy evaluates a pairing between the original ciphertext and $rk_{A \to B}$ to produce a level-2 ciphertext.

#### Homelab & TPM 2.0 Feasibility Assessment
1. **Operational Architecture Mismatch:** The user's deployment pipeline is strictly static and file-based (Git $\to$ static disk store $\to$ read-only FUSE mount). PRE requires an **online, active proxy service** that intercepts file reads or receives network calls to execute re-encryptions. This introduces an online single point of failure, complex network dependencies, and contradicts the local read-only FUSE design.
2. **Key Generation Obstacle:** To generate $rk_{A \to B}$, Alice must either possess Bob's private key, or Alice and Bob must interactively compute $rk_{A \to B}$, or an online Key Generation Center (KGC) must hold master secrets. If Alice is a TPM, the TPM's private key is created with `TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_SENSITIVEDATAORIGIN` and **can never be extracted** to compute $sk_B / sk_A$.
3. **Hardware Execution:** TPMs do not support executing re-encryption algebra over external ciphertexts.
4. **Verdict:** **Infeasible and architecturally antithetical** to static GitOps credential distribution.

### 2.3 Multi-Recipient Key Encapsulation (mKEM) and Public-Key Encryption (mPKE)

#### Mathematical Foundations
Multi-Recipient PKE/KEM was formalized by Bellare, Boldyreva, and Staddon (PKC 2000, Eurocrypt 2003) and Kurosawa (PKC 2002), with subsequent KEM formalizations by Smart (SCN 2004).

The core insight of mKEM is **randomness reuse** in Diffie-Hellman:
1. Sender picks a single ephemeral scalar $r \xleftarrow{R} \mathbb{Z}_q^*$ and computes a single public element $R = r \cdot G$.
2. For each recipient $i \in \{1, \dots, N\}$ with public key $Q_i = d_i \cdot G$, the sender computes shared secret $Z_i = r \cdot Q_i$.
3. The sender derives $K_i = \text{KDF}(Z_i \parallel i \parallel R)$ and encrypts the shared file key $K$:
   $$C_{key, i} = \text{Wrap}_{K_i}(K)$$
4. The output is $(R, C_{key, 1}, \dots, C_{key, N}, \text{Enc}_K(\text{Payload}))$.

#### Contrast Between Discrete-Log (ECC) and Factoring (RSA)
- **In Elliptic Curve Cryptography (ECC):** Randomness reuse saves computation and transmission of the ephemeral public point. Instead of $N$ distinct ephemeral points $R_1, \dots, R_N$, only **one** point $R$ is broadcast. However, $N$ distinct wrapped key stanzas $C_{key, i}$ ($O(N)$) are still mathematically necessary.
- **In RSA (Integer Factorization):** Each host $i$ has an independent RSA modulus $N_i = p_i q_i$. There is **no common cyclic group**. Reusing randomness in naive RSA is disastrous (e.g., Hastad's broadcast attack allows recovering $m$ if $m^3 \pmod{N_1, N_2, N_3}$ is broadcast without padding). RSA-OAEP requires distinct random seeds per recipient.
- Therefore, in RSA, each recipient **must** receive an independent RSA ciphertext $c_i = \text{RSA-OAEP}_{pk_i}(K)$.
- Hence, whether using RSA-OAEP or ECC-mKEM, the header size is strictly $O(N)$.

#### TPM 2.0 Feasibility Assessment
- `cred-fuse` currently uses RSA-2048 and RSA-4096 keys.
- TPM 2.0 command `TPM2_RSA_Decrypt` (TCG Part 3, Sec 15.4) natively decrypts independent RSA-OAEP ciphertexts.
- If ECC is adopted in the future, TPM 2.0 command `TPM2_ECDH_ZGen` (TCG Part 3, Sec 14.5) can compute $Z_i = d_i \cdot R$.
- **Verdict:** True $O(1)$ header native asymmetric encryption does not exist for independent arbitrary public keys. However, **envelope multi-wrapping is mathematically equivalent to the standard mKEM/mPKE paradigm** (Smart 2004) and is 100% compatible with standard TPM 2.0 commands.

### 2.4 Threshold Cryptosystems (Shamir / Pedersen / FROST)

#### Mathematical Foundations
Threshold cryptosystems split a secret or a private key among $n$ parties such that any $t \le n$ parties must collaborate to decrypt a message or produce a signature:
- **Shamir's Secret Sharing (1979):** Polynomial interpolation over a finite field: $f(x) = a_0 + \sum_{j=1}^{t-1} a_j x^j$.
- **Pedersen's Verifiable Secret Sharing (1991)** & **FROST (RFC 9591):** Threshold Schnorr signatures.
- **Threshold Decryption:** A ciphertext is broadcast to all nodes; each node produces a decryption share; $t$ shares are combined to reveal the plaintext.

#### Homelab & TPM 2.0 Feasibility Assessment
1. **Fundamental Operational Inversion:** Threshold cryptography solves the problem where *no single node is trusted* and an interactive quorum of $t$ nodes must authorize an operation.
2. In the user's homelab, the requirement is the **exact opposite**: each server boots, mounts its filesystems, and decrypts credentials **completely autonomously** without network connectivity to other hosts. Requiring an online quorum of hosts to mount `/var/run/credentials` would introduce massive fragility and circular boot dependencies.
3. **Verdict:** Architecturally unsuitable for autonomous per-host FUSE filesystem mounting.

---

### 2.5 Comprehensive TPM 2.0 Hardware Capability Audit

To ground this research in physical hardware constraints, we audit the asymmetric and symmetric capabilities defined in the **TCG TPM 2.0 Library Specification** (Parts 1–4, Revision 1.59, ISO/IEC 11889:2015):

```
+-----------------------------------------------------------------------------+
|                                TPM 2.0 CHIP                                 |
|                                                                             |
|  +----------------------------------+  +---------------------------------+  |
|  |    Supported Crypto Primitives   |  |   Unsupported / Non-Standard    |  |
|  +----------------------------------+  +---------------------------------+  |
|  | - RSA-2048 / RSA-4096            |  | - Bilinear Pairings (e(P,Q))    |  |
|  | - TPM2_RSA_Decrypt (OAEP, NULL)  |  | - Attribute-Based Crypto (ABE)  |  |
|  | - ECC NIST P-256 / P-384         |  | - Proxy Re-Encryption (PRE)    |  |
|  | - TPM2_ECDH_ZGen (Point Mult)    |  | - Threshold Key Generation      |  |
|  | - SHA-256 / SHA-384              |  | - Post-Quantum (ML-KEM/Kyber)   |  |
|  | - HMAC & Transport Sessions      |  | - Hardware AES-GCM (discrete)   |  |
|  +----------------------------------+  +---------------------------------+  |
|                   |                                                         |
|                   v (Low-speed physical bus: 10 - 100 KB/s SPI / I2C / LPC) |
+-------------------|---------------------------------------------------------+
                    | (Small key unwrapping ONLY: 256 or 512 bytes)
                    v
+-----------------------------------------------------------------------------+
|                           HOST CPU RAM (cred-fuse)                          |
|                                                                             |
|  - AES-256-GCM Bulk Decryption (AES-NI: > 4 GB/s)                           |
|  - HKDF-SHA256 Key Derivation (RFC 5869)                                    |
|  - Locked, Non-dumpable Memory (malloc_mlock / OPENSSL_cleanse)             |
+-----------------------------------------------------------------------------+
```

#### Detailed Hardware Constraints
1. **`TPM2_RSA_Decrypt` (TCG Part 3, Section 15.4):**
   - **Input:** Private key handle, ciphertext buffer (`TPM2B_PUBLIC_KEY_RSA`), decryption scheme (`TPMT_RSA_DECRYPT`), and OAEP label (`TPM2B_DATA`).
   - **Padding:** Supports `TPM2_ALG_OAEP` with configurable hash algorithm (SHA-1, SHA-256, SHA-384) and optional label up to 64 bytes (`sizeof(TPMU_HA)`).
   - **Modulus Size:** Standard PC/server TPMs support RSA-2048; enterprise TPMs (Infineon SLB9670, Nuvoton NPCT750) and firmware TPMs (Intel PTT, AMD fTPM) support RSA-4096.
   - **Restriction:** In `cred-fuse`, keys are configured as unrestricted storage/decryption keys (`TPMA_OBJECT_DECRYPT`, without `TPMA_OBJECT_RESTRICTED`), allowing arbitrary user-supplied RSA ciphertexts.

2. **`TPM2_ECDH_ZGen` (TCG Part 3, Section 14.5):**
   - **Input:** ECC private key handle, external public point (`TPM2B_ECC_POINT`).
   - **Output:** Shared secret coordinate $Z = (x, y)$ in `TPM2B_ECC_POINT`.
   - **Curve Support:** NIST P-256 (`TPM2_ECC_NIST_P256`) is universal; P-384 is widespread.

3. **Bus Bandwidth & Latency Constraints:**
   - Physical TPMs interface via SPI (typically 10–43 MHz), I2C (100–400 kHz), or LPC buses.
   - A typical `TPM2_RSA_Decrypt` command takes **15 ms to 60 ms** on discrete TPMs (dTPM), and **2 ms to 8 ms** on firmware TPMs (fTPM).
   - Bulk symmetric decryption over the TPM bus is limited to **10–100 KB/s**, whereas host CPU AES-NI operates at **4–12 GB/s**.
   - Furthermore, symmetric AEAD modes like AES-GCM are optional in TPM 2.0 (Part 2, Table 11) and missing from almost all discrete TPMs (`TPM2_EncryptDecrypt2` only mandates CBC, CFB, OFB, CTR, ECB).
   - **Conclusion:** Hardware TPMs must **only** unwrap an ephemeral key ($O(1)$ operation per file open). All bulk data encryption and authenticated decryption **must execute on the host CPU in secure locked RAM**.

---

## 3. Industry Standards & Prior Art Analysis

Multi-recipient encryption has been standardized and refined across multiple industry specifications. Examining these designs provides critical security patterns for `cred-fuse`.

### 3.1 RFC 5652: Cryptographic Message Syntax (CMS / PKCS #7)

RFC 5652 defines `EnvelopedData`, the foundational standard for S/MIME email and cryptographic containers:

```asn1
EnvelopedData ::= SEQUENCE {
    version CMSVersion,
    originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL,
    recipientInfos RecipientInfos,
    encryptedContentInfo EncryptedContentInfo,
    unprotectedAttrs [1] IMPLICIT UnprotectedAttributes OPTIONAL }

RecipientInfos ::= SET SIZE (1..MAX) OF RecipientInfo

RecipientInfo ::= CHOICE {
    ktri   KeyTransRecipientInfo,
    kari   [1] KeyAgreeRecipientInfo,
    kekri  [2] KEKRecipientInfo,
    pwri   [3] PasswordRecipientInfo,
    ori    [4] OtherRecipientInfo }

KeyTransRecipientInfo ::= SEQUENCE {
    version CMSVersion,
    rid RecipientIdentifier,          -- IssuerAndSerialNumber or SubjectKeyIdentifier
    keyEncryptionAlgorithm KeyEncryptionAlgorithmIdentifier,
    encryptedKey EncryptedKey }
```

#### Architectural Key Takeaways for cred-fuse
1. **Separation of CEK and Content:** A single Content Encryption Key (CEK) encrypts the bulk payload.
2. **Recipient Identification (`rid`):** CMS uses `SubjectKeyIdentifier` (a SHA-1/SHA-256 hash of the recipient's public key) so that a recipient can scan the `RecipientInfos` set and identify its own stanza without attempting trial decryptions.
3. **Weakness in Classic CMS:** In basic CMS `EnvelopedData`, the `RecipientInfos` structure is unauthenticated unless enveloped inside a `SignedData` container. If an attacker strips or modifies recipient stanzas, the recipient cannot detect this prior to or during symmetric payload decryption.

### 3.2 RFC 4880 & RFC 9580: OpenPGP Message Format

OpenPGP (RFC 4880, updated by RFC 9580 in 2024) models multi-recipient encryption through sequential packets:

```
+-------------------------------------------------------+
| Packet 1: PKESK (Public-Key Encrypted Session Key)   | -> Recipient 1 KeyID
+-------------------------------------------------------+
| Packet 2: PKESK (Public-Key Encrypted Session Key)   | -> Recipient 2 KeyID
+-------------------------------------------------------+
| ...                                                   |
+-------------------------------------------------------+
| Packet N: PKESK (Public-Key Encrypted Session Key)   | -> Recipient N KeyID
+-------------------------------------------------------+
| Packet N+1: SEIPD (Sym. Encrypted & Integrity Data)  | -> AES-256-GCM / OCB
+-------------------------------------------------------+
```

- **PKESK Packet (Tag 1):** Contains an 8-byte Key ID (or 0 for anonymous/hidden recipients), the asymmetric algorithm ID, and the encrypted session key.
- **SEIPD v2 Packet (Tag 20, RFC 9580):** Encrypts the payload using an AEAD cipher (AES-256-GCM, ChaCha20-Poly1305, or AES-256-OCB).
- **Security Limitation:** In RFC 4880 (SEIPD v1 with MDC), the PKESK packets were not bound to the MDC. Attackers could splice PKESKs from one message to another. RFC 9580 addresses this by binding packet headers into the AEAD Additional Authenticated Data (AAD).

### 3.3 Age Encryption Specification (FiloSottile)

The `age` encryption tool and format (designed by Filippo Valsorda) provides the modern gold standard for clean, composable file encryption:

```
age-encryption.org/v1
-> X25519 <ephemeral_pk_base64>
<wrapped_file_key_base64>
-> X25519 <ephemeral_pk_base64>
<wrapped_file_key_base64>
--- <header_hmac_base64>
<STREAM-encrypted binary payload...>
```

#### Crucial Innovations in `age`
1. **Header Authentication via MAC:** The single file key decrypts the payload, but it is also used to compute a **Header HMAC** (`--- <hmac>`) over the entire text header including all recipient stanzas.
2. **Tamper Proofing:** If an adversary tampers with, deletes, or reorders any recipient stanza, the derived file key will compute a mismatched HMAC, causing decryption to abort *before* touching the ciphertext payload.
3. **No Malleability:** Splicing recipient stanzas from another file breaks the header MAC.

### 3.4 RFC 9180: Hybrid Public Key Encryption (HPKE) & MLS (RFC 9420)

RFC 9180 standardizes HPKE, providing modern KEM-based hybrid encryption. While RFC 9180 itself focuses on single-recipient mode, the IETF has extended HPKE to multi-recipient scenarios:

1. **Messaging Layer Security (MLS, RFC 9420):**
   - In MLS Section 12.4.3.1 (*Welcome Message*), a group creator sends a single message to onboard multiple new members.
   - The Welcome message contains a `secrets` array: for each new member, the group's `GroupSecrets` struct is encrypted using HPKE to that member's credential public key (`KeyPackage`).
   - The encrypted group state (`encrypted_group_info`) is encrypted once with AES-128-GCM or AES-256-GCM using a key derived from `GroupSecrets`.
2. **COSE-HPKE (`RFC 9052` / `draft-ietf-cose-hpke`) and JOSE-HPKE (`draft-ietf-jose-hpke-encrypt`):**
   - Standardizes multi-recipient envelopes in JSON and CBOR by emitting an array of `recipients` structures wrapping the Content Encryption Key (CEK), followed by a single ciphertext.

### 3.5 Comparative Analysis & Synthesis Matrix

| Metric / Feature | RFC 5652 (CMS) | RFC 9580 (OpenPGP v6) | Age Format | MLS Welcome (RFC 9420) | CRED_ENV v3 (Proposed) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Recipient Overhead** | $O(N)$ stanzas | $O(N)$ PKESKs | $O(N)$ stanzas | $O(N)$ HPKE stanzas | $O(N)$ descriptors |
| **Payload Overhead** | $O(1)$ body | $O(1)$ body | $O(1)$ body | $O(1)$ body | $O(1)$ body |
| **Header Tamper Resistance** | None (unless signed) | Partial (via AAD) | Strong (Header HMAC) | Strong (Authenticated) | **Cryptographic (Full Header in AAD & OAEP Label)** |
| **Hardware Token / TPM Support** | Yes (via PKCS#11) | Partial (smartcards) | Plugins (`age-plugin-tpm`) | Special hardware engines | **Native (Direct ESYS integration)** |
| **Cipher Agility** | High (ASN.1 OIDs) | High (Algorithm IDs) | Low (Opinionated) | Medium (MLS Ciphersuites) | **Strict (Single pinned AEAD ciphersuite)** |
| **C Implementation Complexity** | Extreme (ASN.1/BER) | High (Radix-64 / MPIs)| Medium (String parsing) | High (TLS 1.3 syntax) | **Low (Fixed binary structs, zero allocs)** |

---

## 4. Trade-Off Analysis: Envelope Multi-Wrapping vs. Native Schemes

### 4.1 Storage and Bandwidth Scaling

In envelope multi-wrapping, the file format consists of:
$$\text{Total File Size} = \text{Common Header} + \text{Fixed v3 Header} + (N \times S_{\text{descriptor}}) + S_{\text{ciphertext}}$$

For RSA-2048:
- Key ID (SHA-256 fingerprint): 32 bytes
- Ciphertext Length field: 2 bytes
- RSA-OAEP Ciphertext: 256 bytes
- **Per-Recipient Descriptor Overhead:** $S_{\text{descriptor}} = 290 \text{ bytes}$

For RSA-4096:
- Key ID: 32 bytes, Length: 2 bytes, RSA-OAEP Ciphertext: 512 bytes
- **Per-Recipient Descriptor Overhead:** $S_{\text{descriptor}} = 546 \text{ bytes}$

#### Storage Comparison: 100 KB Credential Deployed to 20 Hosts
- **v2 (Per-Host Independent Files):**
  $$20 \times (16\text{B} + 2\text{B} + 256\text{B} + 12\text{B} + 16\text{B} + 100{,}000\text{B}) = 20 \times 100{,}302\text{B} \approx \mathbf{2{,}006\text{ KB}}$$
- **v3 (Multi-Recipient Single File):**
  $$48\text{B (Fixed)} + (20 \times 290\text{B}) + 100{,}000\text{B} = 48\text{B} + 5{,}800\text{B} + 100{,}000\text{B} = \mathbf{105.8\text{ KB}}$$
- **Storage Savings:** **94.7% reduction** in on-disk and Git repository space.

```
Storage Footprint Comparison (100 KB Credential, RSA-2048)

v2 (20 Files):  [████████████████████████████████████████] 2,006 KB
v3 (1 File):   [██] 105.8 KB
```

---

### 4.2 Cryptographic Metadata Binding (AAD) & Tamper Resistance

A critical security vulnerability in multi-recipient systems is **Franken-envelope and splicing attacks**:
1. **Recipient Splicing:** An attacker takes an encrypted credential authorized only for Host A, extracts Host A's RSA ciphertext, and splices it into an envelope containing high-privilege credentials for Host B.
2. **Recipient Stripping:** An attacker modifies the file to remove logging or auditing recipient descriptors.
3. **Path & Permission Confusion:** An attacker moves `/etc/cred-fuse/store/app.token:0600` to `/etc/cred-fuse/store/root.token:0400`. If path and mode are not bound to the cryptographic keys, `cred-fuse` would decrypt the data under the wrong administrative context.

#### The Multi-Recipient AAD Dilemma
In `cred-fuse` v2, the AAD is:
$$\text{AAD}_{v2} = \text{MAGIC} \parallel \text{version} \parallel \text{rsa\_ct\_len} \parallel \text{ct\_len} \parallel \text{iv} \parallel \text{rel\_path} \parallel \text{mode}$$
And the RSA-OAEP label is:
$$\text{OAEP Label} = \text{hex}(\text{SHA256}(\text{AAD}_{v2})[0..16])$$

In a multi-recipient setting:
- If AAD included the *individual recipient's* key ID or index, then AAD would be different for each recipient.
- But AES-256-GCM produces **only one authentication tag** protecting the shared ciphertext!
- If the tag verified against Host A's AAD, it would fail when verified against Host B's AAD.

#### The Solution: Canonical Recipient Table Hashing
To preserve a single AES-GCM tag while achieving complete cryptographic immutability:
1. Define the **Recipient Table** as the ordered concatenation of all $N$ recipient descriptors:
   $$\mathcal{T} = \text{Desc}_0 \parallel \text{Desc}_1 \parallel \dots \parallel \text{Desc}_{N-1}$$
2. Compute the cryptographic digest of the entire recipient set:
   $$H_{\text{recips}} = \text{SHA-256}(\mathcal{T})$$
3. Define the **Canonical Multi-Recipient AAD**:
   $$\text{AAD}_{v3} = \text{MAGIC} \parallel \text{version} \parallel \text{ciphersuite} \parallel N \parallel H_{\text{recips}} \parallel \text{IV} \parallel \text{ct\_len} \parallel \text{rel\_path} \parallel \text{mode}$$
4. Compute the **RSA-OAEP Label** directly from this AAD:
   $$\text{OAEP Label} = \text{hex}(\text{SHA-256}(\text{AAD}_{v3})[0..16])$$

#### Security Properties Achieved
- **Order and Set Commitment:** If an attacker adds, removes, modifies, or swaps the order of any recipient in the header, $H_{\text{recips}}$ changes. This alters $\text{AAD}_{v3}$, which causes the AES-GCM tag verification (`EVP_DecryptFinal_ex`) to fail immediately with `-EACCES`.
- **Cross-File Splicing Immunity:** Because $\text{AAD}_{v3}$ includes `rel_path` and `mode`, copying a recipient descriptor into another file breaks both the RSA-OAEP label (rejecting the unwrapping inside the TPM with `TPM2_RC_VALUE`) and the AES-GCM tag.
- **Hardware-Enforced Binding:** Even before AES-GCM decryption occurs, the TPM hardware checks the OAEP label during `Esys_RSA_Decrypt`. If an adversary alters the path or mode, the TPM itself aborts the unwrap.

---

### 4.3 Key Commitment & AEAD Security Considerations

Recent cryptographic literature (Albertini et al., 2020; Bellare and Hoang, 2022) highlights that standard AEAD modes, including AES-GCM and ChaCha20-Poly1305, **do not commit to the encryption key**.

In a multi-recipient system, if an adversary could construct an envelope where:
$$\text{Dec}_{K_A}(C) = M_A \quad \text{and} \quad \text{Dec}_{K_B}(C) = M_B \quad (M_A \ne M_B)$$
Host A would decrypt one message, while Host B would decrypt a completely different message from the exact same ciphertext.

#### Mitigation in CRED_ENV v3
1. **Single Master Ephemeral Secret:** The sender generates a single 32-byte cryptographically secure random value: `eph_secret` $\xleftarrow{R} \{0,1\}^{256}$.
2. **Deterministic HKDF Key Derivation (RFC 5869):**
   $$K_{\text{AES}} = \text{HKDF-Expand}(\text{HKDF-Extract}(\text{salt}=\text{IV}, \text{IKM}=\text{eph\_secret}), \text{info}=\text{"CRED\_ENV\_v3\_AES256GCM"}, \text{len}=32)$$
3. Every authorized recipient decrypts the **exact same** `eph_secret` from its RSA-OAEP descriptor.
4. Because all recipients obtain the identical `eph_secret`, they derive the identical $K_{\text{AES}}$.
5. Splicing a bogus key into one recipient's descriptor cannot cause alternative plaintext decryption: it will simply cause `EVP_DecryptFinal_ex` to fail authentication tag validation.

---

### 4.4 Hardware Command Mapping: Esys_RSA_Decrypt vs. Esys_ECDH_ZGen

`cred-fuse` uses the TSS2 ESAPI library (`libtss2-esys`). The table below outlines how `cred-fuse` maps multi-recipient unwrapping to TPM 2.0 commands:

| Asymmetric Primitive | TPM 2.0 Command | TSS2 ESAPI Function | Header Content per Recipient | Performance |
| :--- | :--- | :--- | :--- | :--- |
| **RSA-2048 / 4096** | `TPM2_RSA_Decrypt` | `Esys_RSA_Decrypt` | RSA ciphertext of `eph_secret` (256B / 512B) | 15–50 ms (dTPM), 2–6 ms (fTPM) |
| **ECC NIST P-256** | `TPM2_ECDH_ZGen` | `Esys_ECDH_ZGen` | Ephemeral Point $Q_{\text{eph}}$ (64B) + AES Key Wrap of `eph_secret` (40B) | 8–25 ms (dTPM), 1–3 ms (fTPM) |

Because `cred-fuse` already includes a hardened, battle-tested RSA hardware adapter (`src/tpm_esys.c`) with session parameter encryption and persistent handle binding, **RSA-OAEP-SHA256 is the optimal primary ciphersuite for CRED_ENV v3**.

---

### 4.5 Symmetric Cipher Evaluation: AES-256-GCM vs. ChaCha20-Poly1305 vs. AES-GCM-SIV

During design evaluation, three AEAD candidates were analyzed for `CRED_ENV` v3 payload encryption:
1. **AES-256-GCM (NIST SP 800-38D):** Hardware-accelerated on x86_64 (AES-NI / VAES) and aarch64 (ARMv8 Crypto).
2. **ChaCha20-Poly1305 (RFC 8439):** ARX-based constant-time software cipher.
3. **AES-256-GCM-SIV (RFC 8452):** Synthetic IV mode offering nonce-misuse resistance against broken RNGs.

#### Evaluation & Trade-Off Analysis

| Criteria | AES-256-GCM | ChaCha20-Poly1305 | AES-256-GCM-SIV |
| :--- | :--- | :--- | :--- |
| **Runtime Latency** | $\approx 10\ \mu\text{s}$ (hardware) | $\approx 40\ \mu\text{s}$ (software) | $\approx 20\ \mu\text{s}$ (2-pass hardware) |
| **Dominant Bottleneck** | TPM hardware unwrap ($15\text{--}50\text{ ms}$) dwarfs symmetric cipher execution by $>500\times$. Symmetric runtime is $<0.05\%$ of total time regardless of cipher. |
| **Entropy Context** | `cred-encrypt` runs on an administrative workstation with reliable hardware entropy (`/dev/urandom`), rendering synthetic nonce-misuse protection (SIV) redundant. |
| **Side-Channel Safety** | Hardware AES instructions eliminate cache-timing side channels on target server hardware. |
| **Implementation Stability** | Already implemented, hardened, and verified in `cred-fuse`. Zero code churn. |

#### Decision
**Retain AES-256-GCM:** 
Because encryption occurs offline in a trusted workstation environment with strong entropy, and decryption latency is overwhelmingly dominated by TPM hardware I/O, switching symmetric ciphers introduces unnecessary churn without measurable security or operational benefit. Additionally, because the format version (`version == 3`) implicitly defines the entire cryptographic suite, a separate `cipher_suite` field in the header is redundant and dropped.

---

## 5. Concrete Design Proposal: CRED_ENV v3 Multi-Recipient Format

### 5.1 Binary Header Specification

The `CRED_ENV` v3 format adheres to strict binary alignment rules:
- All integer fields are explicitly sized and stored in **big-endian (network byte order)**.
- Structures use `__attribute__((packed))` to ensure identical layout across compilers and architectures.
- Static assertions (`_Static_assert`) enforce struct sizes at compile time.

```
+-------------------------------------------------------------------------+
|                  CRED_ENV v3 Binary Container Layout                    |
+-------------------------------------------------------------------------+
| OFFSET | SIZE   | FIELD NAME       | DESCRIPTION                        |
+--------+--------+------------------+------------------------------------+
| 0      | 8 B    | magic            | ASCII "CRED_ENV"                   |
| 8      | 8 B    | version          | uint64_t = 3 (Big-Endian)          |
| 16     | 2 B    | recipient_count  | uint16_t = N (1 <= N <= 256)       |
| 18     | 4 B    | ciphertext_len   | uint32_t = Plaintext byte length   |
| 22     | 12 B   | iv               | AES-GCM IV / HKDF Salt             |
| 34     | 16 B   | tag              | AES-GCM 128-bit Authentication Tag |
+--------+--------+------------------+------------------------------------+
| 50     | N*288B | recipients[N]    | Array of Fixed 288-Byte Descriptors|
|        |        |                  | (See Section 5.2)                  |
+--------+--------+------------------+------------------------------------+
| EndHdr | Var    | ciphertext       | AES-256-GCM Ciphertext Payload     |
+-------------------------------------------------------------------------+
```

#### C Header Definitions (`src/envelope.h`)

```c
#define CRED_ENV_MAX_RECIPIENTS 256

/* Fixed 50-byte header preceding the dynamic recipient array */
struct cred_env_v3_fixedhdr {
    struct cred_env_commonhdr common; /* 16 bytes: magic[8] + version[8] */
    uint16_t recipient_count;         /* big-endian: 1 to 256 */
    uint32_t ciphertext_len;          /* big-endian: length of encrypted body */
    uint8_t iv[CRED_ENV_IV_LEN];      /* 12 bytes */
    uint8_t tag[CRED_ENV_TAG_LEN];    /* 16 bytes */
} __attribute__((packed));
_Static_assert(sizeof(struct cred_env_v3_fixedhdr) == 50, 
               "CRED_ENV v3 fixed header must be exactly 50 bytes");
```

---

### 5.2 Recipient Descriptor Layout

To maximize operational simplicity and eliminate variable-offset parsing, `CRED_ENV` v3 **standardizes exclusively on RSA-2048**. 
- **Silicon Ubiquity:** Virtually 100% of discrete and firmware TPM 2.0 chips on Linux systems (servers, desktops, embedded devices) support RSA-2048. RSA-4096 is frequently unsupported or exhibits massive latency spikes (>150ms) on constrained TPM hardware.
- **Fixed-Stride Indexing:** Each recipient descriptor is a fixed-size **288-byte structure** ($32\text{ bytes Key ID} + 256\text{ bytes RSA Ciphertext}$). This allows in-memory recipient tables to be accessed via direct $O(1)$ array indexing (`recipients[i]`), completely eliminating variable-length descriptor loops.

```c
struct cred_env_v3_recipient {
    uint8_t key_id[32];                     /* SHA-256 fingerprint of target RSA-2048 modulus */
    uint8_t rsa_ct[TPM2_RSA2048_KEY_BYTES]; /* 256 bytes RSA-OAEP ciphertext */
} __attribute__((packed));
_Static_assert(sizeof(struct cred_env_v3_recipient) == 288,
               "Recipient descriptor must be exactly 288 bytes");
```

On disk, the recipient table size scales strictly linearly:
$$\text{Table Size}(N) = N \times 288\text{ bytes}$$

#### Key Identification: SHA-256 Modulus Digest
The 32-byte `key_id` is computed deterministically as:
$$\text{key\_id} = \text{SHA-256}(\text{RSA-2048 modulus bytes in big-endian})$$
- **Universal Derivation:** Produces an identical 32-byte identifier whether extracted offline from a PEM file (`tpm_pubkey.pem`), an OpenSSL `EVP_PKEY`, or a live TPM hardware handle via `Esys_ReadPublic`.
- **Fast In-Memory Matching:** On startup, `mount.cred-fuse` computes its own 32-byte `key_id` once. On file inspection, it performs a simple 32-byte `CRYPTO_memcmp` across the array of descriptors. If not matched, it immediately rejects with `-EKEYREJECTED` without touching the TPM hardware.

---

### 5.3 Canonical AAD Construction & Two-Tier Binding

To guarantee complete tamper-proofing, the encryption and decryption processes construct the canonical AAD as follows:

```
+-----------------------------------------------------------------------------+
|                      Canonical AAD Memory Buffer Format                     |
+-----------------------------------------------------------------------------+
| Size    | Field              | Value / Source                               |
+---------+--------------------+----------------------------------------------+
| 8 B     | magic              | "CRED_ENV"                                   |
| 8 B     | version            | 0x0000000000000003 (uint64_t BE)             |
| 2 B     | recipient_count    | N (uint16_t BE)                              |
| 32 B    | recips_digest      | SHA-256(recipients[0] ... recipients[N-1])   |
| 12 B    | iv                 | 12-byte IV from fixed header                 |
| 4 B     | ciphertext_len     | uint32_t BE                                  |
| Var     | target_binding     | "<clean_path>:<octal_mode>" (e.g. "tls:0400")|
+-----------------------------------------------------------------------------+
```

#### Formatting Function (`src/envelope_v3.c`)

```c
static int format_credential_aad_v3(uint8_t *buf, size_t buf_sz, size_t *aad_len_out,
                                    uint16_t recipient_count,
                                    const uint8_t recips_digest[32],
                                    const uint8_t iv[CRED_ENV_IV_LEN],
                                    uint32_t ciphertext_len,
                                    const char *rel_path, mode_t mode) {
    if (!buf || buf_sz == 0 || !recips_digest || !iv || !rel_path || !aad_len_out) {
        return -EINVAL;
    }

    const char *clean_path = NULL;
    int r = validate_relative_path(rel_path, &clean_path);
    if (r < 0) return r;

    char path_buf[PATH_MAX + 16];
    int ret = snprintf(path_buf, sizeof(path_buf), "%s:%04o", 
                       clean_path, (unsigned int)(mode & 07777));
    if (ret < 0 || (size_t)ret >= sizeof(path_buf)) return -ENAMETOOLONG;

    size_t path_len = strlen(path_buf);
    size_t total_len = 8 + 8 + 2 + 32 + 12 + 4 + path_len;
    if (total_len > buf_sz) return -ENAMETOOLONG;

    uint64_t ver_be = htobe64(CRED_ENV_VERSION_3);
    uint16_t rc_be  = htobe16(recipient_count);
    uint32_t cl_be  = htobe32(ciphertext_len);

    uint8_t *p = buf;
    memcpy(p, CRED_ENV_MAGIC, 8);             p += 8;
    memcpy(p, &ver_be, sizeof(ver_be));       p += sizeof(ver_be);
    memcpy(p, &rc_be, sizeof(rc_be));         p += sizeof(rc_be);
    memcpy(p, recips_digest, 32);             p += 32;
    memcpy(p, iv, CRED_ENV_IV_LEN);           p += CRED_ENV_IV_LEN;
    memcpy(p, &cl_be, sizeof(cl_be));         p += sizeof(cl_be);
    memcpy(p, path_buf, path_len);            p += path_len;

    *aad_len_out = total_len;
    return 0;
}
```

---

### 5.4 Mathematical Plaintext Overhead & Inspection Math

In `cred-fuse`, the FUSE filesystem driver dynamically computes the size of unencrypted files during `getattr` and `lookup` operations by calling `envelope_inspect_file(fd, raw_size, max_size)`.

Because `CRED_ENV` v3 standardizes on fixed-size 288-byte RSA-2048 recipient descriptors and eliminates redundant ciphersuite fields, the overhead calculation is strictly linear and requires **zero loop iterations**:
$$\text{Total Overhead}_{v3}(N) = \text{sizeof}(\text{struct cred\_env\_v3\_fixedhdr}) + (N \times \text{sizeof}(\text{struct cred\_env\_v3\_recipient}))$$
$$\text{Total Overhead}_{v3}(N) = 50 + (N \times 288)\text{ bytes}$$

$$\text{Plaintext Size} = \text{Raw File Size on Disk} - (50 + N \times 288)$$

Validation checks enforced during inspection:
1. $\text{Raw File Size} > \text{Total Overhead}_{v3}(N)$.
2. $\text{ciphertext\_len} == (\text{Raw File Size} - \text{Total Overhead}_{v3}(N))$.
3. $\text{Plaintext Size} \le \text{MAX\_ALLOWED\_FILE\_SIZE}$ (16 MB).

---

## 6. Systems C Implementation Architecture for cred-fuse

### 6.1 Envelope Inspection (`inspect_envelope_v3`)

Because recipient descriptors have a fixed stride of 288 bytes, header inspection operates in **$O(1)$ constant time** without looping:

```c
ssize_t inspect_envelope_v3(const struct cred_env_hdr *hdr, size_t hdr_len,
                            off_t raw_size, size_t max_size,
                            struct env_data *out) {
    if (!hdr || hdr_len < sizeof(struct cred_env_v3_fixedhdr) || raw_size < 0) {
        return -EINVAL;
    }

    if (memcmp(hdr->common.magic, CRED_ENV_MAGIC, CRED_ENV_MAGIC_LEN) != 0) {
        return -EBADMSG;
    }
    if (be64toh(hdr->common.version) != CRED_ENV_VERSION_3) {
        return -EPROTONOSUPPORT;
    }

    const struct cred_env_v3_fixedhdr *fhdr = (const struct cred_env_v3_fixedhdr *)hdr;
    uint16_t recipient_count = be16toh(fhdr->recipient_count);
    uint32_t ciphertext_len = be32toh(fhdr->ciphertext_len);

    if (recipient_count == 0 || recipient_count > CRED_ENV_MAX_RECIPIENTS) {
        return -EBADMSG;
    }

    /* O(1) direct mathematical overhead calculation */
    size_t table_size = (size_t)recipient_count * sizeof(struct cred_env_v3_recipient);
    size_t total_overhead = sizeof(struct cred_env_v3_fixedhdr) + table_size;

    if ((off_t)total_overhead >= raw_size) {
        return -EBADMSG;
    }

    off_t pt_size = raw_size - total_overhead;
    if (pt_size != (off_t)ciphertext_len || pt_size > (off_t)SSIZE_MAX) {
        return -EBADMSG;
    }
    if (max_size > 0 && (size_t)pt_size > max_size) {
        return -EFBIG;
    }

    if (out) {
        out->version = CRED_ENV_VERSION_3;
        out->plaintext_len = (size_t)pt_size;
        out->v3.recipient_count = recipient_count;
        out->v3.ciphertext_len = ciphertext_len;
        out->v3.overhead = total_overhead;
        out->v3.iv = fhdr->iv;
        out->v3.tag = fhdr->tag;
        out->v3.recipients = (hdr_len >= total_overhead) ? 
            (const struct cred_env_v3_recipient *)(((const uint8_t *)hdr) + sizeof(struct cred_env_v3_fixedhdr)) : NULL;
        out->v3.ciphertext = (hdr_len >= total_overhead) ? 
            (((const uint8_t *)hdr) + total_overhead) : NULL;
    }

    return (ssize_t)pt_size;
}
```
    if (max_size > 0 && (size_t)pt_size > max_size) {
        return -EFBIG;
    }

    if (out) {
        out->version = CRED_ENV_VERSION_3;
        out->plaintext_len = (size_t)pt_size;
        out->v3.recipient_count = recipient_count;
        out->v3.overhead = total_overhead;
        out->v3.iv = fhdr->iv;
        out->v3.tag = fhdr->tag;
        out->v3.recipients_raw = ((const uint8_t *)hdr) + sizeof(struct cred_env_v3_fixedhdr);
        out->v3.recipients_len = total_overhead - sizeof(struct cred_env_v3_fixedhdr);
        out->v3.ciphertext = ((const uint8_t *)hdr) + total_overhead;
    }

    return (ssize_t)pt_size;
}
```

#### Adapting `envelope_inspect_file` for Dynamic Headers
Currently, `envelope_inspect_file_version` in `src/envelope.c` executes a single `pread` of `sizeof(struct cred_env_hdr)` (556 bytes). With $N=10$ recipients, the v3 header can span $\approx 3 \text{ KB}$.
- **Resolution:** `envelope_inspect_file_version` reads a default buffer of **8192 bytes** (spanning up to 27 RSA-2048 recipients). If `recipient_count` indicates a larger header, it dynamically allocates locked memory and reads the complete header.

---

### 6.2 Decryption & Recipient Matching Flow (`decrypt_envelope_v3`)

The decryption flow executed by `mount.cred-fuse` upon file read:

```
+-----------------------------------------------------------------------------+
|                          Host Decryption Workflow                           |
+-----------------------------------------------------------------------------+
|                                                                             |
| 1. Query Host TPM Identity                                                  |
|    - Retrieve pinned RSA modulus from pinned_key structure                  |
|    - Compute host_key_id = SHA256(pinned_key.modulus)                      |
|                                                                             |
| 2. Header Parsing & Recipient Matching                                      |
|    - Read fixed header & iterate over recipient descriptors                 |
|    - For each descriptor i:                                                 |
|        if CRYPTO_memcmp(desc[i].key_id, host_key_id, 32) == 0:             |
|            MATCH FOUND -> selected_descriptor = i                           |
|    - If no match found: return -EKEYREJECTED (NO TPM CALL MADE!)            |
|                                                                             |
| 3. Construct Canonical AAD & OAEP Label                                     |
|    - Compute recips_digest = SHA256(all_recipient_descriptors)              |
|    - Format AAD_v3(magic, ver, recips_digest, iv, ct_len, rel_path, mode)   |
|    - Compute OAEP label = hex(SHA256(AAD_v3)[0..16])                        |
|                                                                             |
| 4. Hardware TPM Unwrapping                                                  |
|    - Call tpm_unwrap(selected_desc.rsa_ct, rsa_ct_len, label, &eph_secret)  |
|    - TPM executes Esys_RSA_Decrypt over encrypted session                   |
|    - Returns 32-byte eph_secret into locked memory                          |
|                                                                             |
| 5. Symmetric Key Derivation & AEAD Decryption                               |
|    - Derive AES key: HKDF-SHA256(eph_secret, salt=iv, info="v3")            |
|    - OPENSSL_cleanse(eph_secret)                                            |
|    - Execute do_aes_decrypt(iv, tag, ct, pt_len, AAD_v3, aes_key, out)      |
|    - OPENSSL_cleanse(aes_key)                                               |
|                                                                             |
+-----------------------------------------------------------------------------+
```

#### Detailed C Implementation (`src/envelope_v3.c`)

```c
int decrypt_envelope_v3(const uint8_t *enc_data, size_t enc_len,
                        const char *rel_path, mode_t mode,
                        struct decrypted_node *out) {
    if (!enc_data || !rel_path || !out) return -EINVAL;

    struct env_data ed = {0};
    ssize_t pt_size = inspect_envelope_v3((const struct cred_env_hdr *)enc_data,
                                          enc_len, (off_t)enc_len, 0, &ed);
    if (pt_size < 0) return (int)pt_size;

    /* 1. Retrieve host pinned TPM key identity */
    uint8_t host_key_id[32];
    int r = tpm_get_pinned_modulus_digest(host_key_id);
    if (r < 0) return r;

    /* 2. Direct O(1) array scan of recipient descriptors for host key ID */
    const uint8_t *matched_rsa_ct = NULL;

    for (uint16_t i = 0; i < ed.v3.recipient_count; i++) {
        if (CRYPTO_memcmp(ed.v3.recipients[i].key_id, host_key_id, 32) == 0) {
            matched_rsa_ct = ed.v3.recipients[i].rsa_ct;
            break;
        }
    }

    if (!matched_rsa_ct) {
        /* Host is not an authorized recipient: fail immediately without touching TPM */
        return -EKEYREJECTED;
    }

    /* 3. Compute digest of entire recipient table */
    size_t table_len = (size_t)ed.v3.recipient_count * sizeof(struct cred_env_v3_recipient);
    uint8_t recips_digest[32];
    unsigned int digest_len = 0;
    if (EVP_Digest(ed.v3.recipients, table_len,
                   recips_digest, &digest_len, EVP_sha256(), NULL) != 1) {
        return -EIO;
    }

    /* 4. Format Canonical AAD and compute OAEP label */
    uint8_t aad[PATH_MAX + 128];
    size_t aad_len = 0;
    r = format_credential_aad_v3(aad, sizeof(aad), &aad_len,
                                 ed.v3.recipient_count, recips_digest,
                                 ed.v3.iv, (uint32_t)ed.plaintext_len,
                                 rel_path, mode);
    if (r < 0) return r;

    uint8_t label[33];
    r = compute_oaep_label(aad, aad_len, label);
    if (r < 0) {
        OPENSSL_cleanse(aad, sizeof(aad));
        return r;
    }

    /* 5. Unwrap ephemeral secret via hardware TPM */
    struct decrypted_node eph_secret = { 0 };
    r = tpm_unwrap(matched_rsa_ct, TPM2_RSA2048_KEY_BYTES, label, &eph_secret);
    OPENSSL_cleanse(label, sizeof(label));
    if (r < 0) {
        clean_decrypted_node(&eph_secret);
        OPENSSL_cleanse(aad, sizeof(aad));
        return r;
    }

    if (eph_secret.len != 32) {
        clean_decrypted_node(&eph_secret);
        OPENSSL_cleanse(aad, sizeof(aad));
        return -EBADMSG;
    }

    /* 6. Derive AES key via HKDF */
    uint8_t aes_key_bytes[32];
    r = derive_hkdf_aes_key(eph_secret.buf, eph_secret.len,
                            ed.v3.iv, CRED_ENV_IV_LEN,
                            "CRED_ENV_v3_AES256GCM",
                            aes_key_bytes);
    clean_decrypted_node(&eph_secret);
    if (r < 0) {
        OPENSSL_cleanse(aad, sizeof(aad));
        return r;
    }

    /* 7. Authenticate and decrypt payload */
    struct decrypted_node aes_key_node = {
        .buf = aes_key_bytes,
        .len = sizeof(aes_key_bytes),
        .allocated_size = sizeof(aes_key_bytes),
        .uid_slot = 0
    };

    r = do_aes_decrypt(ed.v3.iv, ed.v3.tag, ed.v3.ciphertext, ed.plaintext_len,
                       aad, aad_len, &aes_key_node, out);

    OPENSSL_cleanse(aes_key_bytes, sizeof(aes_key_bytes));
    OPENSSL_cleanse(aad, sizeof(aad));
    return r;
}
```

---

### 6.3 Encryption CLI Flow (`cred-encrypt`)

The updated `cred-encrypt` command accepts multiple target public keys:

```bash
# Encrypt credential once for web01, web02, and backup01
cred-encrypt \
  -k /keys/web01.pub \
  -k /keys/web02.pub \
  -k /keys/backup01.pub \
  -p certs/production.key \
  -m 0400 \
  -i plaintext.key \
  -o store/certs/production.key.env
```

#### Algorithmic Encryption Steps
1. Parse multiple `-k / --pubkey` arguments into an array of `EVP_PKEY*` structures.
2. Generate random 12-byte IV using `RAND_bytes`.
3. Generate random 32-byte `eph_secret` using `RAND_bytes`.
4. Derive $K_{\text{AES}}$ via HKDF-SHA256.
5. Allocate recipient descriptor buffers. For each recipient $i$:
   - Extract RSA modulus bytes and compute $\text{SHA-256}(\text{modulus})$.
   - Populate descriptor header.
6. Compute $H_{\text{recips}} = \text{SHA-256}(\mathcal{T})$.
7. Format canonical $\text{AAD}_{v3}$ and compute OAEP label.
8. Encrypt payload once using AES-256-GCM with $K_{\text{AES}}$, `iv`, and $\text{AAD}_{v3}$, yielding `tag` and `ciphertext`.
9. For each recipient $i$:
   - Encrypt `eph_secret` using recipient's public key with RSA-OAEP-SHA256 and the computed OAEP label:
     `EVP_PKEY_encrypt_init`, `EVP_PKEY_CTX_set_rsa_padding(RSA_PKCS1_OAEP_PADDING)`, `EVP_PKEY_CTX_set_rsa_oaep_md(EVP_sha256())`, `EVP_PKEY_CTX_set0_rsa_oaep_label()`.
   - Store encrypted ciphertext directly into descriptor $i$.
10. Atomically write complete binary container (`fixedhdr` + descriptors + `ciphertext`) via temporary file and `renameat2(RENAME_NOREPLACE)`.
11. Securely zeroize and unlock all sensitive memory buffers.

---

### 6.4 Failure Modes, Error Propagation, and Defense-in-Depth

| Failure Condition | Detection Point | Error Code | TPM Impact |
| :--- | :--- | :--- | :--- |
| **Host not in recipient list** | Linear scan of `key_id` in `decrypt_envelope_v3` | `-EKEYREJECTED` | **Zero.** Aborts before touching TPM bus or allocating session handles. |
| **Path or mode tampered on disk** | Hardware OAEP label unwrap in `Esys_RSA_Decrypt` | `-EKEYREJECTED` / `TPM2_RC_VALUE` | TPM detects OAEP decoding failure; payload unwrap fails in hardware. |
| **Recipient descriptor altered/spliced** | AES-GCM tag validation (`EVP_DecryptFinal_ex`) | `-EACCES` | Tag check fails; decrypted plaintext never returned to caller. |
| **Corrupted file / truncated header** | `inspect_envelope_v3` bounds check | `-EBADMSG` | Aborts immediately during size inspection. |
| **Dictionary Lockout (DA Attack)** | TPM authorization failure | `-EKEYREJECTED` | Isolated; key is configured with `TPMA_OBJECT_NODA` to prevent lockout. |

---

## 7. Conclusion & Recommendations

### 7.1 Summary of Findings
1. **Native Multi-Party Cryptography (ABE, PRE, Threshold):**
   - Attribute-Based Encryption (CP-ABE) fundamentally requires bilinear pairings over pairing-friendly curves, which **do not exist** on commodity TPM 2.0 hardware and are absent from TCG specifications.
   - Proxy Re-Encryption (PRE) requires active online proxy services and private key extraction, violating both TPM hardware isolation and static GitOps deployment models.
   - Threshold systems (FROST) require multi-node interactive quorums, contradicting independent host boot and local FUSE mounting.
2. **Standard Multi-Recipient Envelopes:**
   - Multi-recipient envelope encryption—wrapping a single ephemeral symmetric key $N$ times under independent public keys alongside an authenticated $O(1)$ ciphertext—is the industry standard across RFC 5652 (CMS), RFC 9580 (OpenPGP), Age, and RFC 9420 (MLS).
   - It is mathematically equivalent to multi-recipient KEM (Smart 2004) and is natively supported by standard TPM 2.0 hardware commands (`TPM2_RSA_Decrypt`).
3. **Storage & Performance Wins:**
   - Adopting `CRED_ENV` v3 reduces storage by **90–98%** across multi-node clusters.
   - Decryption overhead for non-recipient nodes is zero TPM cycles (instant reject via key ID scan).
4. **Security Binding:**
   - Hashing the entire recipient table into the Canonical AAD ($H_{\text{recips}}$) alongside the relative path and mode completely eliminates recipient splicing, franken-envelope attacks, and permission confusion.

### 7.2 Implementation Roadmap for cred-fuse
1. **Phase 1 (Format Extension):** Define `struct cred_env_v3_fixedhdr` and `struct cred_env_v3_recipient` (fixed 288 bytes) in `src/envelope.h`. Implement `inspect_envelope_v3` in a new file `src/envelope_v3.c`.
2. **Phase 2 (TPM Modulus Digest Helper):** Add `tpm_get_pinned_modulus_digest()` to `src/tpm_esys.c` to expose the SHA-256 fingerprint of `pinned_key.modulus` without additional TPM bus overhead.
3. **Phase 3 (Decryption & Inspection Dispatch):** Wire `inspect_envelope_v3` into `envelope_inspectors[3]` and `decrypt_envelope_v3` into `envelope_decryptors[3]`. Increase default pread buffer in `envelope_inspect_file_version` to 8192 bytes.
4. **Phase 4 (Multi-Key CLI Encryption):** Update `cred-encrypt` to accept multiple `-k` parameters and serialize v3 envelopes.
5. **Phase 5 (Pipeline Integration):** Update homelab YAML manifest parser to invoke `cred-encrypt` once per multi-target credential, committing a single `.env` file to Git.

---

## 8. Primary Sources & References

### Standards & Specifications
1. **Trusted Computing Group (TCG):**
   - *Trusted Platform Module Library Specification, Family "2.0", Level 00, Revision 01.59* (ISO/IEC 11889:2015):
     - Part 1: Architecture (`TPM2_RSA_Decrypt`, `TPM2_ECDH_ZGen`, Session Encryption).
     - Part 2: Structures (`TPMT_PUBLIC`, `TPMT_SENSITIVE`, `TPM2B_NAME`, `TPMA_OBJECT`).
     - Part 3: Commands (Section 15.4: `TPM2_RSA_Decrypt`; Section 14.5: `TPM2_ECDH_ZGen`).
     - *TCG Algorithm Registry*, Revision 1.34 (Supported RSA, ECC, and symmetric algorithms).
2. **Internet Engineering Task Force (IETF) RFCs:**
   - **RFC 5652:** Housley, R., *Cryptographic Message Syntax (CMS)*, September 2009. (Section 6: `EnvelopedData`).
   - **RFC 9580:** Wouters, P., et al., *OpenPGP Message Format*, July 2024. (Section 5.1: PKESK; Section 5.13: SEIPD v2).
   - **RFC 4880:** Callas, J., et al., *OpenPGP Message Format*, November 2007.
   - **RFC 9180:** Barnes, R., et al., *Hybrid Public Key Encryption (HPKE)*, February 2022.
   - **RFC 9420:** Barnes, R., et al., *The Messaging Layer Security (MLS) Protocol*, July 2023. (Section 12.4.3: Welcome Message).
   - **RFC 5869:** Krawczyk, H. and Eronen, P., *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*, May 2010.
   - **RFC 3394:** Schaad, J. and Housley, R., *Advanced Encryption Standard (AES) Key Wrap Algorithm*, September 2002.
   - **RFC 9591:** Komlo, C. and Goldberg, I., *The FROST Two-Round Threshold Signature Scheme*, June 2024.
3. **OpenSSL APIs:**
   - `EVP_PKEY_encrypt(3)`, `EVP_PKEY_CTX_set_rsa_oaep_label(3)`, `EVP_KDF(3)` (HKDF provider), `EVP_CIPHER_CTX_ctrl(3)` (`EVP_CTRL_AEAD_SET_TAG`, `EVP_CTRL_AEAD_SET_IVLEN`).

### Academic Literature
1. **Attribute-Based Encryption:**
   - Sahai, A., Waters, B. *Fuzzy Identity-Based Encryption*. In: Advances in Cryptology – EUROCRYPT 2005, LNCS 3494, pp. 457–473, Springer, 2005.
   - Goyal, V., Pandey, O., Sahai, A., Waters, B. *Attribute-Based Encryption for Fine-Grained Access Control of Encrypted Data*. In: Proceedings of the 13th ACM Conference on Computer and Communications Security (CCS 2006), pp. 89–98, ACM, 2006.
   - Bethencourt, J., Sahai, A., Waters, B. *Ciphertext-Policy Attribute-Based Encryption*. In: 2007 IEEE Symposium on Security and Privacy (S&P '07), pp. 321–334, IEEE, 2007.
2. **Proxy Re-Encryption:**
   - Blaze, M., Bleumer, G., Strauss, M. *Divertible protocols and atomic proxy cryptography*. In: Advances in Cryptology – EUROCRYPT '98, LNCS 1403, pp. 127–144, Springer, 1998.
   - Ateniese, G., Fu, K., Green, M., Hohenberger, S. *Improved Proxy Re-Encryption Schemes with Applications to Secure Distributed Storage*. In: ACM Transactions on Information and System Security (TISSEC), Vol. 9, No. 1, pp. 1–30, 2006.
3. **Multi-Recipient Public-Key Cryptography:**
   - Bellare, M., Boldyreva, A., Staddon, J. *Randomness Re-use in Multi-recipient Encryption Schemes*. In: Practice and Theory in Public Key Cryptography (PKC 2000), LNCS 1751, pp. 85–99, Springer, 2000.
   - Kurosawa, K. *Multi-recipient Public-Key Encryption with Shortened Ciphertext*. In: Public Key Cryptography (PKC 2002), LNCS 2274, pp. 48–63, Springer, 2002.
   - Smart, N. P. *Efficient Key Encapsulation to Multiple Parties*. In: Security in Communication Networks (SCN 2004), LNCS 3352, pp. 208–219, Springer, 2004.
4. **Key Commitment & Authenticated Encryption Security:**
   - Albertini, A., Duong, T., Gueron, S., Kölbl, S., Luykx, A., Schmieg, S. *How to Abuse and Fix Authenticated Encryption Without Key Commitment*. In: USENIX Security Symposium 2020.
   - Bellare, M., Hoang, V. T. *Efficient schemes for committing authenticated encryption*. In: Advances in Cryptology – EUROCRYPT 2022.
5. **Threshold Cryptography:**
   - Shamir, A. *How to Share a Secret*. In: Communications of the ACM, Vol. 22, No. 11, pp. 612–613, 1979.
   - Pedersen, T. P. *Non-Interactive and Information-Theoretic Secure Verifiable Secret Sharing*. In: Advances in Cryptology – CRYPTO '91, LNCS 576, pp. 129–140, Springer, 1991.
