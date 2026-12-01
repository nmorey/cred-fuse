#ifndef CRED_FUSE_TPM_H
#define CRED_FUSE_TPM_H

#if defined(CRED_FUSE_ENABLE_SWTPM) && !defined(CRED_FUSE_INSECURE_TEST_BUILD)
#error "CRED_FUSE_ENABLE_SWTPM can only be enabled if CRED_FUSE_INSECURE_TEST_BUILD is set"
#endif

#include <stddef.h>
#include <stdint.h>
#include "secure_mem.h"

/*
 * Initialize the TPM subsystem: validate TCTI, connect, pin the public key and object Name.
 * If pubkey_path is non-NULL, verifies against the pinned public key on disk.
 * Returns 0 on success, or negative errno on failure.
 */
int tpm_init(const char *tcti, uint32_t handle, const char *pubkey_path);

/*
 * Checks if the TPM is in dictionary attack lockout mode and verifies the key Name.
 * Returns 0 on success, or negative errno on failure (e.g. -EKEYREJECTED if locked out).
 */
int tpm_check_health(void);

/*
 * Performs ECDH key exchange using TPM2_ECDH_ZGen with the pinned persistent ECC key.
 * Takes the 64-byte uncompressed ephemeral public point (X || Y).
 * Computes the shared point Z and writes its 32-byte X coordinate into shared_z_out.
 * Transport session parameter encryption is used to protect Z across the bus.
 * Returns 0 on success, or negative errno on failure.
 */
int tpm_ecdh_zgen(const uint8_t eph_pubkey[64], uint8_t shared_z_out[32]);

/*
 * Retrieve the 32-byte key_id = SHA-256(X || Y) of the pinned host TPM ECC public key.
 * Populates key_id_out with 32 bytes.
 * Returns 0 on success, or negative errno on error.
 */
int tpm_get_key_id(uint8_t key_id_out[32]);

/*
 * Validates a TCTI configuration string against allowed schemes and paths.
 * Returns 1 if valid, 0 if invalid.
 */
int validate_tcti(const char *tcti);

/*
 * Setup or verify persistent TPM ECC decryption key at `handle`.
 * If handle is already provisioned with a valid ECC key:
 *   - Exports public key to out_pubkey_path (or verifies match if file exists).
 *   - Returns 0 on success (or negative errno on failure).
 * If handle is occupied by an invalid/incompatible object:
 *   - Never evicts; prints error with manual tpm2_evictcontrol instruction.
 *   - Returns -EEXIST or negative errno.
 * If handle is empty:
 *   - Refuses if out_pubkey_path already exists.
 *   - Creates primary SRK, creates child ECC key, loads and persists to `handle`.
 *   - Exports public key to out_pubkey_path atomically.
 *   - Returns 0 on success (or negative errno on failure).
 */
int tpm_setup_key(const char *tcti, uint32_t handle, const char *owner_auth, const char *out_pubkey_path);

/*
 * Cleanup any cached TPM state, locks, or sessions.
 */
void tpm_cleanup(void);

#endif /* CRED_FUSE_TPM_H */
