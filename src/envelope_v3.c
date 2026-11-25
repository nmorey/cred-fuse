#define _DEFAULT_SOURCE
#define _GNU_SOURCE

#include "envelope.h"
#include "secure_mem.h"
#include "pubkey.h"
#include "tpm.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <endian.h>
#include <limits.h>

#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>

#define CRED_ENV_V3_KDF_INFO "CRED_ENV_v3_AES256GCM"

static int derive_hkdf_aes_key_v3(const uint8_t *eph_secret, size_t secret_len,
                                 const uint8_t *salt, size_t salt_len,
                                 const char *info,
                                 uint8_t aes_key_out[32]) {
    if (!eph_secret || secret_len == 0 || !salt || salt_len == 0 || !info || !aes_key_out) {
        return -EINVAL;
    }

    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (!kdf) {
        return -EIO;
    }

    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (!kctx) {
        return -ENOMEM;
    }

    OSSL_PARAM params[5];
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA256", 0);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)eph_secret, secret_len);
    params[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, salt_len);
    params[3] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)info, strlen(info));
    params[4] = OSSL_PARAM_construct_end();

    int ret = (EVP_KDF_derive(kctx, aes_key_out, 32, params) == 1) ? 0 : -EIO;
    EVP_KDF_CTX_free(kctx);
    return ret;
}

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
    if (r < 0) {
        return r;
    }

    char path_buf[PATH_MAX + 16];
    int ret = snprintf(path_buf, sizeof(path_buf), "%s:%04o", clean_path, (unsigned int)(mode & 07777));
    if (ret < 0 || (size_t)ret >= sizeof(path_buf)) {
        return -ENAMETOOLONG;
    }

    size_t path_len = strlen(path_buf);
    size_t total_len = 8 + 8 + 2 + 32 + 12 + 4 + path_len;
    if (total_len > buf_sz) {
        return -ENAMETOOLONG;
    }

    uint64_t ver_be = htobe64(CRED_ENV_VERSION_3);
    uint16_t rc_be  = htobe16(recipient_count);
    uint32_t cl_be  = htobe32(ciphertext_len);

    uint8_t *p = buf;
    memcpy(p, CRED_ENV_MAGIC, CRED_ENV_MAGIC_LEN); p += CRED_ENV_MAGIC_LEN;
    memcpy(p, &ver_be, sizeof(ver_be));            p += sizeof(ver_be);
    memcpy(p, &rc_be, sizeof(rc_be));              p += sizeof(rc_be);
    memcpy(p, recips_digest, 32);                  p += 32;
    memcpy(p, iv, CRED_ENV_IV_LEN);                p += CRED_ENV_IV_LEN;
    memcpy(p, &cl_be, sizeof(cl_be));              p += sizeof(cl_be);
    memcpy(p, path_buf, path_len);                 p += path_len;

    *aad_len_out = total_len;
    return 0;
}

ssize_t inspect_envelope_v3(const struct cred_env_hdr *hdr, size_t hdr_len,
                            off_t raw_size, size_t max_size,
                            struct env_data *out) {
    if (!hdr || hdr_len < CRED_ENV_V3_FIXED_HDR_SIZE || raw_size < 0) {
        return -EINVAL;
    }

    if (memcmp(hdr->common.magic, CRED_ENV_MAGIC, CRED_ENV_MAGIC_LEN) != 0) {
        return -EBADMSG;
    }

    if (be64toh(hdr->common.version) != CRED_ENV_VERSION_3) {
        return -EPROTONOSUPPORT;
    }

    const cred_env_v3_hdr *fhdr = &hdr->v3;
    uint16_t recipient_count = be16toh(fhdr->recipient_count);
    uint32_t ciphertext_len = be32toh(fhdr->ciphertext_len);

    if (recipient_count == 0 || recipient_count > CRED_ENV_MAX_RECIPIENTS) {
        return -EBADMSG;
    }

    size_t table_size = (size_t)recipient_count * sizeof(struct cred_env_v3_recipient);
    size_t total_overhead = CRED_ENV_V3_FIXED_HDR_SIZE + table_size;

    if (raw_size <= (off_t)total_overhead) {
        return -EBADMSG;
    }

    off_t plaintext_size = raw_size - total_overhead;
    if (plaintext_size != (off_t)ciphertext_len || plaintext_size > (off_t)SSIZE_MAX) {
        return -EBADMSG;
    }
    if (max_size > 0 && (size_t)plaintext_size > max_size) {
        return -EFBIG;
    }

    if (out) {
        out->version = CRED_ENV_VERSION_3;
        out->plaintext_len = (size_t)plaintext_size;
        out->v3.recipient_count = recipient_count;
        out->v3.ciphertext_len = ciphertext_len;
        out->v3.overhead = total_overhead;
        out->v3.iv = fhdr->iv;
        out->v3.tag = fhdr->tag;

        if (hdr_len >= total_overhead) {
            out->v3.recipients = (const struct cred_env_v3_recipient *)(((const uint8_t *)hdr) + CRED_ENV_V3_FIXED_HDR_SIZE);
            out->v3.ciphertext = ((const uint8_t *)hdr) + total_overhead;
        } else {
            out->v3.recipients = NULL;
            out->v3.ciphertext = NULL;
        }
    }

    return (ssize_t)plaintext_size;
}

int decrypt_envelope_v3(const uint8_t *enc_data, size_t enc_len,
                        const char *rel_path, mode_t mode,
                        struct decrypted_node *out) {
    if (!enc_data || !rel_path || !out) {
        return -EINVAL;
    }

    const struct cred_env_hdr *hdr = (const struct cred_env_hdr *)enc_data;
    struct env_data ed = {0};
    ssize_t pt_size = inspect_envelope_v3(hdr, enc_len, (off_t)enc_len, 0, &ed);
    if (pt_size < 0) {
        return (int)pt_size;
    }

    /* 1. Retrieve host pinned TPM key identity */
    uint8_t host_key_id[32];
    int r = tpm_get_modulus_digest(host_key_id);
    if (r < 0) {
        return r;
    }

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

    /* 3. Compute digest of recipient key_ids (N * 32 bytes) */
    uint8_t recips_digest[32];
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    if (!mctx || EVP_DigestInit_ex(mctx, EVP_sha256(), NULL) != 1) {
        if (mctx) EVP_MD_CTX_free(mctx);
        return -EIO;
    }
    for (uint16_t i = 0; i < ed.v3.recipient_count; i++) {
        if (EVP_DigestUpdate(mctx, ed.v3.recipients[i].key_id, 32) != 1) {
            EVP_MD_CTX_free(mctx);
            return -EIO;
        }
    }
    unsigned int digest_len = 0;
    if (EVP_DigestFinal_ex(mctx, recips_digest, &digest_len) != 1 || digest_len != 32) {
        EVP_MD_CTX_free(mctx);
        return -EIO;
    }
    EVP_MD_CTX_free(mctx);

    /* 4. Format Canonical AAD and compute OAEP label */
    uint8_t aad[PATH_MAX + 128];
    size_t aad_len = 0;
    r = format_credential_aad_v3(aad, sizeof(aad), &aad_len,
                                 ed.v3.recipient_count, recips_digest,
                                 ed.v3.iv, ed.v3.ciphertext_len,
                                 rel_path, mode);
    if (r < 0) {
        return r;
    }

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

    /* 6. Derive AES-256 key via HKDF */
    uint8_t aes_key_bytes[32];
    r = derive_hkdf_aes_key_v3(eph_secret.buf, eph_secret.len,
                               ed.v3.iv, CRED_ENV_IV_LEN,
                               CRED_ENV_V3_KDF_INFO,
                               aes_key_bytes);
    clean_decrypted_node(&eph_secret);
    if (r < 0) {
        OPENSSL_cleanse(aad, sizeof(aad));
        return r;
    }

    struct decrypted_node aes_key_node = {
        .buf = aes_key_bytes,
        .len = sizeof(aes_key_bytes),
        .allocated_size = sizeof(aes_key_bytes),
        .uid_slot = 0
    };

    /* 7. Authenticated AES-GCM decryption */
    r = do_aes_decrypt(ed.v3.iv, ed.v3.tag, ed.v3.ciphertext, ed.v3.ciphertext_len,
                       aad, aad_len,
                       &aes_key_node, out);

    OPENSSL_cleanse(aes_key_bytes, sizeof(aes_key_bytes));
    OPENSSL_cleanse(aad, sizeof(aad));
    return r;
}

int encrypt_envelope_v3_multi(size_t num_recipients, EVP_PKEY **pkeys,
                              const char *rel_path, mode_t mode,
                              const uint8_t *plaintext, size_t pt_len,
                              uint8_t **out_buf, size_t *out_len) {
    if (!pkeys || num_recipients == 0 || num_recipients > CRED_ENV_MAX_RECIPIENTS ||
        !rel_path || !plaintext || pt_len == 0 || !out_buf || !out_len) {
        return -EINVAL;
    }

    for (size_t i = 0; i < num_recipients; i++) {
        if (!pkeys[i] || EVP_PKEY_get_size(pkeys[i]) != TPM2_RSA2048_KEY_BYTES) {
            return -EINVAL;
        }
    }

    size_t table_sz = num_recipients * sizeof(struct cred_env_v3_recipient);
    size_t header_len = CRED_ENV_V3_FIXED_HDR_SIZE + table_sz;
    if (pt_len > SIZE_MAX - header_len) {
        return -EFBIG;
    }

    size_t total_len = header_len + pt_len;
    uint8_t *envelope = malloc(total_len);
    if (!envelope) {
        return -ENOMEM;
    }

    struct cred_env_hdr *hdr = (struct cred_env_hdr *)envelope;
    memcpy(hdr->common.magic, CRED_ENV_MAGIC, CRED_ENV_MAGIC_LEN);
    hdr->common.version = htobe64(CRED_ENV_VERSION_3);
    hdr->v3.recipient_count = htobe16((uint16_t)num_recipients);
    hdr->v3.ciphertext_len = htobe32((uint32_t)pt_len);

    struct cred_env_v3_recipient *recips = 
        (struct cred_env_v3_recipient *)(envelope + CRED_ENV_V3_FIXED_HDR_SIZE);
    uint8_t *ciphertext = envelope + header_len;

    uint8_t eph_secret[32];
    uint8_t aes_key[32];
    uint8_t recips_digest[32];
    uint8_t aad[PATH_MAX + 128];
    size_t aad_len = 0;
    uint8_t oaep_label[33];

    EVP_CIPHER_CTX *cctx = NULL;
    int ret = -EIO;

    if (RAND_bytes(eph_secret, sizeof(eph_secret)) != 1 || RAND_bytes(hdr->v3.iv, CRED_ENV_IV_LEN) != 1) {
        ret = -EIO;
        goto out;
    }

    for (size_t i = 0; i < num_recipients; i++) {
        int r = get_rsa_pubkey_modulus_digest(pkeys[i], recips[i].key_id);
        if (r < 0) {
            ret = r;
            goto out;
        }
    }

    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    if (!mctx || EVP_DigestInit_ex(mctx, EVP_sha256(), NULL) != 1) {
        if (mctx) EVP_MD_CTX_free(mctx);
        ret = -EIO;
        goto out;
    }
    for (size_t i = 0; i < num_recipients; i++) {
        if (EVP_DigestUpdate(mctx, recips[i].key_id, 32) != 1) {
            EVP_MD_CTX_free(mctx);
            ret = -EIO;
            goto out;
        }
    }
    unsigned int dlen = 0;
    if (EVP_DigestFinal_ex(mctx, recips_digest, &dlen) != 1 || dlen != 32) {
        EVP_MD_CTX_free(mctx);
        ret = -EIO;
        goto out;
    }
    EVP_MD_CTX_free(mctx);

    if (format_credential_aad_v3(aad, sizeof(aad), &aad_len, (uint16_t)num_recipients,
                                recips_digest, hdr->v3.iv, (uint32_t)pt_len,
                                rel_path, mode) < 0) {
        ret = -EINVAL;
        goto out;
    }

    if (compute_oaep_label(aad, aad_len, oaep_label) < 0) {
        ret = -EIO;
        goto out;
    }

    for (size_t i = 0; i < num_recipients; i++) {
        EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new(pkeys[i], NULL);
        if (!pctx || EVP_PKEY_encrypt_init(pctx) <= 0 ||
            EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_OAEP_PADDING) <= 0 ||
            EVP_PKEY_CTX_set_rsa_oaep_md(pctx, EVP_sha256()) <= 0 ||
            EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, EVP_sha256()) <= 0) {
            if (pctx) EVP_PKEY_CTX_free(pctx);
            ret = -EIO;
            goto out;
        }

        uint8_t *label_copy = OPENSSL_malloc(sizeof(oaep_label));
        if (!label_copy) {
            EVP_PKEY_CTX_free(pctx);
            ret = -ENOMEM;
            goto out;
        }
        memcpy(label_copy, oaep_label, sizeof(oaep_label));
        if (EVP_PKEY_CTX_set0_rsa_oaep_label(pctx, label_copy, (int)sizeof(oaep_label)) <= 0) {
            OPENSSL_free(label_copy);
            EVP_PKEY_CTX_free(pctx);
            ret = -EIO;
            goto out;
        }

        size_t rsa_encrypted_len = TPM2_RSA2048_KEY_BYTES;
        if (EVP_PKEY_encrypt(pctx, recips[i].rsa_ct, &rsa_encrypted_len, eph_secret, sizeof(eph_secret)) <= 0 ||
            rsa_encrypted_len != TPM2_RSA2048_KEY_BYTES) {
            EVP_PKEY_CTX_free(pctx);
            ret = -EIO;
            goto out;
        }
        EVP_PKEY_CTX_free(pctx);
    }

    if (derive_hkdf_aes_key_v3(eph_secret, sizeof(eph_secret), hdr->v3.iv, CRED_ENV_IV_LEN,
                               CRED_ENV_V3_KDF_INFO, aes_key) < 0) {
        ret = -EIO;
        goto out;
    }

    cctx = EVP_CIPHER_CTX_new();
    if (!cctx ||
        EVP_EncryptInit_ex(cctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_SET_IVLEN, CRED_ENV_IV_LEN, NULL) != 1 ||
        EVP_EncryptInit_ex(cctx, NULL, NULL, aes_key, hdr->v3.iv) != 1) {
        ret = -EIO;
        goto out;
    }

    int outlen = 0;
    if (EVP_EncryptUpdate(cctx, NULL, &outlen, aad, (int)aad_len) != 1 ||
        EVP_EncryptUpdate(cctx, ciphertext, &outlen, plaintext, (int)pt_len) != 1 ||
        EVP_EncryptFinal_ex(cctx, ciphertext + outlen, &outlen) != 1 ||
        EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_GET_TAG, CRED_ENV_TAG_LEN, hdr->v3.tag) != 1) {
        ret = -EIO;
        goto out;
    }

    *out_buf = envelope;
    *out_len = total_len;
    envelope = NULL;
    ret = 0;

out:
    if (cctx) EVP_CIPHER_CTX_free(cctx);
    if (envelope) free(envelope);
    OPENSSL_cleanse(eph_secret, sizeof(eph_secret));
    OPENSSL_cleanse(aes_key, sizeof(aes_key));
    OPENSSL_cleanse(oaep_label, sizeof(oaep_label));
    OPENSSL_cleanse(aad, sizeof(aad));
    return ret;
}

int encrypt_envelope_v3(EVP_PKEY *pkey, const char *rel_path, mode_t mode,
                        const uint8_t *plaintext, size_t pt_len,
                        uint8_t **out_buf, size_t *out_len) {
    return encrypt_envelope_v3_multi(1, &pkey, rel_path, mode, plaintext, pt_len, out_buf, out_len);
}
