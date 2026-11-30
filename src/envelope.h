#ifndef CRED_FUSE_ENVELOPE_H
#define CRED_FUSE_ENVELOPE_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "secure_mem.h"
#include "pubkey.h"

#define CRED_ENV_MAGIC "CRED_ENV"
#define CRED_ENV_MAGIC_LEN 8

enum cred_env_version {
    CRED_ENV_VERSION_INVALID = 0,
    CRED_ENV_VERSION_1       = 1,
    CRED_ENV_VERSION_2       = 2,
    CRED_ENV_VERSION_3       = 3,
    _CRED_ENV_VERSION_MAX,
};

#define CRED_ENV_CUR_VERSION CRED_ENV_VERSION_3

#define CRED_ENV_IV_LEN 12
#define CRED_ENV_TAG_LEN 16
#define CRED_ENV_MAX_RECIPIENTS 256

/* 1. Common 16-byte fixed prefix across all envelope versions */
struct cred_env_commonhdr {
    char magic[CRED_ENV_MAGIC_LEN]; /* "CRED_ENV" */
    uint64_t version;               /* big-endian format version */
} __attribute__((packed));
_Static_assert(sizeof(struct cred_env_commonhdr) == 16, "Common header size must be 16 bytes");

/* 2. Version 3 multi-recipient descriptors (Pure ECC NIST P-256) */
struct cred_env_v3_recipient {
    uint8_t key_id[32];           /* SHA-256(recipient_pubkey.X || recipient_pubkey.Y) */
    uint8_t ephemeral_pubkey[64]; /* Fresh uncompressed (X || Y) curve point */
    uint8_t wrapped_secret[40];   /* AES-256-KW (RFC 3394) of 32-byte eph_secret */
} __attribute__((packed));
_Static_assert(sizeof(struct cred_env_v3_recipient) == 136, "Recipient descriptor must be 136 bytes");

/* Version 3 fixed header extension preceding recipient array */
typedef struct cred_env_v3_hdr {
    uint16_t recipient_count;         /* big-endian: 1 to 256 */
    uint32_t ciphertext_len;          /* big-endian: length of encrypted body */
    uint8_t iv[CRED_ENV_IV_LEN];      /* 12 bytes */
    uint8_t tag[CRED_ENV_TAG_LEN];    /* 16 bytes */
} __attribute__((packed)) cred_env_v3_hdr;
_Static_assert(sizeof(cred_env_v3_hdr) == 34, "v3 header extension must be 34 bytes");

#define CRED_ENV_V3_FIXED_HDR_SIZE (sizeof(struct cred_env_commonhdr) + sizeof(cred_env_v3_hdr))
_Static_assert(CRED_ENV_V3_FIXED_HDR_SIZE == 50, "v3 fixed header size must be 50 bytes");

/* 3. Envelope header */
struct cred_env_hdr {
    struct cred_env_commonhdr common;
    cred_env_v3_hdr v3;
} __attribute__((packed));

/* 4. In-memory parsed envelope representations */
typedef struct env_data_v3 {
    uint16_t recipient_count;
    uint32_t ciphertext_len;
    size_t overhead;
    const uint8_t *iv;
    const uint8_t *tag;
    const struct cred_env_v3_recipient *recipients;
    const uint8_t *ciphertext;
} env_data_v3;

struct env_data {
    uint64_t version;
    size_t plaintext_len;
    env_data_v3 v3;
};

typedef int (*decrypt_envelope_fn)(const uint8_t *enc_data, size_t enc_len,
                                   const char *rel_path, mode_t mode,
                                   struct decrypted_node *out);

typedef ssize_t (*inspect_envelope_fn)(const struct cred_env_hdr *hdr, size_t hdr_len,
                                       off_t raw_size, size_t max_size,
                                       struct env_data *out);

extern const decrypt_envelope_fn envelope_decryptors[_CRED_ENV_VERSION_MAX];
extern const inspect_envelope_fn envelope_inspectors[_CRED_ENV_VERSION_MAX];

/* Common inspection interfaces */
ssize_t envelope_inspect_header_version(const struct cred_env_hdr *hdr, size_t hdr_len,
                                        off_t raw_size, size_t max_size,
                                        uint64_t min_version,
                                        struct env_data *out);

ssize_t envelope_inspect_file_version(int fd, off_t raw_size, size_t max_size,
                                      uint64_t min_version,
                                      struct env_data *out);

ssize_t envelope_inspect_header(const struct cred_env_hdr *hdr, size_t hdr_len,
                                off_t raw_size, size_t max_size);

ssize_t envelope_inspect_file(int fd, off_t raw_size, size_t max_size);

/* Common path validation helper: ensures non-empty, no leading slashes, no '..' traversal */
int validate_relative_path(const char *rel_path, const char **clean_path_out);

/* Mode parser helper */
int parse_octal_mode(const char *mode_str, mode_t *mode_out);

/* Shared low-level AES-256-GCM decryptor */
int do_aes_decrypt(const uint8_t *iv,
                   const uint8_t *tag,
                   const uint8_t *ciphertext, size_t ciphertext_len,
                   const uint8_t *aad, size_t aad_len,
                   const struct decrypted_node *aes_key,
                   struct decrypted_node *out);

/* Top-level envelope decryption dispatch */
int decrypt_envelope(const uint8_t *enc_data, size_t enc_len,
                     const char *rel_path, mode_t mode,
                     struct decrypted_node *out);

int decrypt_envelope_version(const uint8_t *enc_data, size_t enc_len,
                             const char *rel_path, mode_t mode,
                             struct decrypted_node *out,
                             uint64_t *version_out);

int decrypt_credential(int fd, const char *rel_path, struct decrypted_node *out);

/* Version 3 Envelope Handlers */
ssize_t inspect_envelope_v3(const struct cred_env_hdr *hdr, size_t hdr_len,
                            off_t raw_size, size_t max_size,
                            struct env_data *out);

int decrypt_envelope_v3(const uint8_t *enc_data, size_t enc_len,
                        const char *rel_path, mode_t mode,
                        struct decrypted_node *out);

int encrypt_envelope_v3_multi(size_t num_recipients, EVP_PKEY **pkeys,
                              const char *rel_path, mode_t mode,
                              const uint8_t *plaintext, size_t pt_len,
                              uint8_t **out_buf, size_t *out_len);

#endif /* CRED_FUSE_ENVELOPE_H */
