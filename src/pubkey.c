#define _DEFAULT_SOURCE
#define _GNU_SOURCE

#include "pubkey.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <syslog.h>

#include <openssl/pem.h>
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#include <openssl/err.h>

#include <tss2/tss2_mu.h>
#include <tss2/tss2_tpm2_types.h>

int get_ecc_pubkey_point(EVP_PKEY *pkey, uint8_t point_out[TPM2_ECC256_POINT_BYTES]) {
    if (!pkey || !point_out) {
        return -EINVAL;
    }
    if (!EVP_PKEY_is_a(pkey, "EC")) {
        return -EINVAL;
    }
    char group[32] = {0};
    EVP_PKEY_get_utf8_string_param(pkey, OSSL_PKEY_PARAM_GROUP_NAME, group, sizeof(group), NULL);
    if (strcmp(group, "prime256v1") != 0 && strcmp(group, "P-256") != 0 && strcmp(group, "secp256r1") != 0) {
        return -EINVAL;
    }

    size_t pub_len = 0;
    if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, NULL, 0, &pub_len) != 1 || pub_len != 65) {
        return -EINVAL;
    }
    uint8_t pub_buf[65];
    if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, pub_buf, sizeof(pub_buf), &pub_len) != 1 ||
        pub_len != 65 || pub_buf[0] != 0x04) {
        return -EINVAL;
    }

    memcpy(point_out, pub_buf + 1, TPM2_ECC256_POINT_BYTES);
    return 0;
}

int get_ecc_pubkey_key_id(EVP_PKEY *pkey, uint8_t key_id_out[32]) {
    if (!pkey || !key_id_out) {
        return -EINVAL;
    }
    uint8_t point[TPM2_ECC256_POINT_BYTES];
    int r = get_ecc_pubkey_point(pkey, point);
    if (r < 0) {
        return r;
    }

    unsigned int digest_len = 0;
    if (EVP_Digest(point, sizeof(point), key_id_out, &digest_len, EVP_sha256(), NULL) != 1 || digest_len != 32) {
        return -EIO;
    }
    return 0;
}

EVP_PKEY *load_ecc_pubkey_evp(const char *path, int require_secure_perms,
                              uint8_t point_out[TPM2_ECC256_POINT_BYTES]) {
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        syslog(LOG_ERR, "load_ecc_pubkey_evp: Failed to open %s: %s", path, strerror(errno));
        fprintf(stderr, "Error: Failed to open public key %s: %s\n", path, strerror(errno));
        return NULL;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        syslog(LOG_ERR, "load_ecc_pubkey_evp: %s is not a regular file", path);
        fprintf(stderr, "Error: Public key %s must be a regular file.\n", path);
        close(fd);
        return NULL;
    }

    if (require_secure_perms) {
        if ((st.st_uid != 0 && st.st_uid != geteuid()) ||
            (st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
            syslog(LOG_ERR, "load_ecc_pubkey_evp: %s has insecure ownership or write permissions (uid=%u, mode=%04o)",
                   path, st.st_uid, (unsigned int)(st.st_mode & 07777));
            fprintf(stderr, "Error: tpm_pubkey %s must be owned by root and not writable by group or others.\n", path);
            close(fd);
            return NULL;
        }
    }

    if (st.st_size <= 0 || st.st_size > 8192) {
        syslog(LOG_ERR, "load_ecc_pubkey_evp: Invalid file size for %s", path);
        fprintf(stderr, "Error: Invalid file size for public key %s.\n", path);
        close(fd);
        return NULL;
    }

    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) < 0) {
        close(fd);
        return NULL;
    }

    uint8_t buf[8192];
    size_t bytes_read = 0;
    while (bytes_read < (size_t)st.st_size) {
        ssize_t rd = pread(fd, buf + bytes_read, (size_t)st.st_size - bytes_read, (off_t)bytes_read);
        if (rd < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return NULL;
        }
        if (rd == 0) {
            close(fd);
            return NULL;
        }
        bytes_read += (size_t)rd;
    }
    close(fd);

    // 1. Try parsing as PEM public key (e.g. from tpm2_readpublic -f pem)
    BIO *bio = BIO_new_mem_buf(buf, (int)bytes_read);
    if (bio) {
        EVP_PKEY *pkey = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
        if (pkey) {
            EVP_PKEY *second = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
            if (second) {
                fprintf(stderr, "Error: Public key file '%s' contains multiple PEM keys (expected exactly one).\n", path);
                EVP_PKEY_free(second);
                EVP_PKEY_free(pkey);
                BIO_free(bio);
                return NULL;
            }

            uint8_t pt[TPM2_ECC256_POINT_BYTES];
            if (get_ecc_pubkey_point(pkey, pt) == 0) {
                if (point_out) {
                    memcpy(point_out, pt, sizeof(pt));
                }
                BIO_free(bio);
                return pkey;
            }
            fprintf(stderr, "Error: Public key '%s' is not a valid NIST P-256 ECC key.\n", path);
            EVP_PKEY_free(pkey);
            BIO_free(bio);
            return NULL;
        }
        BIO_free(bio);
        ERR_clear_error();
    }

    // 2. Try parsing as TSS TPM2B_PUBLIC binary (e.g. from tpm2_create -u)
    TPM2B_PUBLIC pub = {0};
    size_t offset = 0;
    TSS2_RC rc = Tss2_MU_TPM2B_PUBLIC_Unmarshal(buf, bytes_read, &offset, &pub);
    if (rc == TSS2_RC_SUCCESS && offset == bytes_read) {
        if (pub.publicArea.type == TPM2_ALG_ECC &&
            pub.publicArea.parameters.eccDetail.curveID == TPM2_ECC_NIST_P256 &&
            pub.publicArea.unique.ecc.x.size == TPM2_ECC256_COORD_BYTES &&
            pub.publicArea.unique.ecc.y.size == TPM2_ECC256_COORD_BYTES) {

            uint8_t pub_point[65];
            pub_point[0] = 0x04;
            memcpy(pub_point + 1, pub.publicArea.unique.ecc.x.buffer, 32);
            memcpy(pub_point + 33, pub.publicArea.unique.ecc.y.buffer, 32);

            EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
            if (pctx) {
                if (EVP_PKEY_fromdata_init(pctx) == 1) {
                    OSSL_PARAM params[3];
                    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, "P-256", 0);
                    params[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, pub_point, sizeof(pub_point));
                    params[2] = OSSL_PARAM_construct_end();
                    EVP_PKEY *pkey = NULL;
                    if (EVP_PKEY_fromdata(pctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) == 1 && pkey) {
                        EVP_PKEY_CTX_free(pctx);
                        if (point_out) {
                            memcpy(point_out, pub_point + 1, TPM2_ECC256_POINT_BYTES);
                        }
                        return pkey;
                    }
                }
                EVP_PKEY_CTX_free(pctx);
            }
        }
    }

    syslog(LOG_ERR, "load_ecc_pubkey_evp: %s is neither a valid ECC NIST P-256 PEM nor TPM2B_PUBLIC file", path);
    fprintf(stderr, "Error: Public key %s is neither a valid ECC NIST P-256 PEM nor TPM2B_PUBLIC file.\n", path);
    return NULL;
}
