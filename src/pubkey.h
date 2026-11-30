#ifndef CRED_FUSE_PUBKEY_H
#define CRED_FUSE_PUBKEY_H

#include <stddef.h>
#include <stdint.h>
#include <openssl/evp.h>

#define TPM2_ECC256_COORD_BYTES 32
#define TPM2_ECC256_POINT_BYTES 64

/*
 * Load a NIST P-256 ECC public key from a PEM or TSS2 TPM2B_PUBLIC file.
 * If require_secure_perms is non-zero, enforces root/euid ownership and no group/other write bits.
 * Optionally outputs the raw uncompressed (X || Y) 64 bytes.
 * Returns an EVP_PKEY* on success (caller must EVP_PKEY_free), or NULL on error.
 */
EVP_PKEY *load_ecc_pubkey_evp(const char *path, int require_secure_perms,
                              uint8_t point_out[TPM2_ECC256_POINT_BYTES]);

/*
 * Extract raw (X || Y) 64 bytes from an ECC NIST P-256 EVP_PKEY.
 * Returns 0 on success, or negative errno on error.
 */
int get_ecc_pubkey_point(EVP_PKEY *pkey, uint8_t point_out[TPM2_ECC256_POINT_BYTES]);

/*
 * Compute the 32-byte key_id = SHA-256(X || Y) from an ECC NIST P-256 EVP_PKEY.
 * Returns 0 on success, or negative errno on error.
 */
int get_ecc_pubkey_key_id(EVP_PKEY *pkey, uint8_t key_id_out[32]);

#endif /* CRED_FUSE_PUBKEY_H */
