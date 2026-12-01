#define _DEFAULT_SOURCE
#define _GNU_SOURCE

#include "tpm.h"
#include "secure_mem.h"
#include "pubkey.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>
#include <syslog.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <tss2/tss2_esys.h>
#include <tss2/tss2_tctildr.h>
#include <tss2/tss2_rc.h>

#define TPM_TIMEOUT_MS 5000

struct pinned_tpm_key {
    pthread_mutex_t lock;
    uint8_t point[TPM2_ECC256_POINT_BYTES];
    size_t point_len;
    uint8_t key_id[32];
    TPM2B_NAME name;
    uint16_t session_aes_bits;
};

static struct pinned_tpm_key pinned_key = {
    .lock = PTHREAD_MUTEX_INITIALIZER,
    .point = {0},
    .point_len = 0,
    .key_id = {0},
    .name = {0},
    .session_aes_bits = 0
};

static char *cached_tcti = NULL;
static uint32_t cached_handle = 0;
static char *cached_pubkey = NULL;

int validate_tcti(const char *tcti) {
    if (!tcti || *tcti == '\0') {
        return 0;
    }

    const char *allowed_schemes[] = {
        "device",
#ifdef CRED_FUSE_ENABLE_SWTPM
        "swtpm",
#endif
    };
    size_t allowed_count = sizeof(allowed_schemes) / sizeof(allowed_schemes[0]);

    const char *colon = strchr(tcti, ':');
    size_t scheme_len = colon ? (size_t)(colon - tcti) : strlen(tcti);

    // 1. Validate Scheme
    int scheme_found = 0;
    const char *scheme = NULL;
    for (size_t i = 0; i < allowed_count; i++) {
        if (scheme_len == strlen(allowed_schemes[i]) && strncmp(tcti, allowed_schemes[i], scheme_len) == 0) {
            scheme_found = 1;
            scheme = allowed_schemes[i];
            break;
        }
    }
    if (!scheme_found) {
        return 0; // Unknown or forbidden scheme (e.g., tabrmd, mssim, none)
    }

    // Bare scheme without ':options' (e.g., "device", "swtpm")
    if (!colon) {
#ifdef CRED_FUSE_ENABLE_SWTPM
        if (strcmp(scheme, "swtpm") == 0) {
            return 0; // Bare "swtpm" defaults to TCP; require "swtpm:path=/..."
        }
#endif
        if (strcmp(scheme, "device") == 0) {
            return 0; // Bare "device" can fall back to /dev/tpm0; require "device:/dev/tpmrm..."
        }
        return 0;
    }

    const char *options = colon + 1;
    if (*options == '\0') {
        return 0; // Empty options trailing a colon is invalid
    }

    // 2. Validate Options based on Scheme
    if (strcmp(scheme, "device") == 0) {
        // Must use the in-kernel TPM resource manager: e.g. /dev/tpmrm0
        if (strncmp(options, "/dev/tpmrm", 10) != 0 || options[10] == '\0') {
            return 0;
        }
        for (size_t i = 10; options[i] != '\0'; i++) {
            char c = options[i];
            if (!(c >= '0' && c <= '9')) {
                return 0; // Block raw /dev/tpm0, path traversal, or non-digits
            }
        }
    }
#ifdef CRED_FUSE_ENABLE_SWTPM
    else if (strcmp(scheme, "swtpm") == 0) {
        if (strncmp(options, "path=", 5) != 0 || options[5] == '\0') {
            return 0; // Require explicit UNIX domain socket path
        }
        const char *sock_path = options + 5;
        if (sock_path[0] != '/') {
            return 0; // Must be absolute path
        }
        if (strstr(sock_path, "..")) {
            return 0; // Block path traversal
        }
    }
#endif
    else {
        return 0;
    }

    return 1;
}

static int verify_and_pin_tpm_key(ESYS_CONTEXT *esys_ctx, ESYS_TR key_handle) {
    int ret = 0;

    pthread_mutex_lock(&pinned_key.lock);

    if (pinned_key.name.size == 0) {
        TPM2B_PUBLIC *out_public = NULL;
        TPM2B_NAME *name = NULL;
        TPM2B_NAME *qualified_name = NULL;

        TSS2_RC rc = Esys_ReadPublic(esys_ctx, key_handle,
                                     ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                                     &out_public, &name, &qualified_name);
        if (rc != TSS2_RC_SUCCESS || !out_public || !name) {
            syslog(LOG_ERR, "verify_and_pin_tpm_key: Esys_ReadPublic failed: %s (0x%x)", Tss2_RC_Decode(rc), rc);
            Esys_Free(out_public);
            Esys_Free(name);
            Esys_Free(qualified_name);
            if (rc == TSS2_ESYS_RC_IO_ERROR || rc == TSS2_TCTI_RC_IO_ERROR || rc == TSS2_TCTI_RC_NO_CONNECTION) {
                ret = -ETIMEDOUT;
            } else if (rc == TSS2_ESYS_RC_TRY_AGAIN || rc == TSS2_TCTI_RC_TRY_AGAIN) {
                ret = -EAGAIN;
            } else {
                ret = -ENODEV;
            }
            goto out;
        }

        TPMA_OBJECT req_attrs = TPMA_OBJECT_FIXEDTPM |
                                TPMA_OBJECT_FIXEDPARENT |
                                TPMA_OBJECT_SENSITIVEDATAORIGIN |
                                TPMA_OBJECT_DECRYPT |
                                TPMA_OBJECT_NODA;

        if (out_public->publicArea.type != TPM2_ALG_ECC ||
            out_public->publicArea.parameters.eccDetail.curveID != TPM2_ECC_NIST_P256 ||
            (out_public->publicArea.objectAttributes & req_attrs) != req_attrs) {
            syslog(LOG_ERR, "verify_and_pin_tpm_key: TPM handle 0x%08x has invalid type, curve, or object attributes (0x%08x)",
                   cached_handle, out_public->publicArea.objectAttributes);
            fprintf(stderr, "Error: TPM handle 0x%08x is not a hardware-bound ECC NIST P-256 decryption key.\n",
                    cached_handle);
            Esys_Free(out_public);
            Esys_Free(name);
            Esys_Free(qualified_name);
            ret = -EKEYREJECTED;
            goto out;
        }

        if (out_public->publicArea.objectAttributes & TPMA_OBJECT_RESTRICTED) {
            syslog(LOG_ERR, "verify_and_pin_tpm_key: TPM handle 0x%08x is a restricted decryption key (0x%08x)",
                   cached_handle, out_public->publicArea.objectAttributes);
            fprintf(stderr, "Error: TPM handle 0x%08x is a restricted decryption key (e.g. Storage Key). An unrestricted decryption key is required.\n",
                    cached_handle);
            Esys_Free(out_public);
            Esys_Free(name);
            Esys_Free(qualified_name);
            ret = -EKEYREJECTED;
            goto out;
        }

        if (out_public->publicArea.unique.ecc.x.size != 32 ||
            out_public->publicArea.unique.ecc.y.size != 32) {
            syslog(LOG_ERR, "verify_and_pin_tpm_key: TPM handle 0x%08x has invalid coordinate sizes (%u, %u)",
                   cached_handle, out_public->publicArea.unique.ecc.x.size, out_public->publicArea.unique.ecc.y.size);
            Esys_Free(out_public);
            Esys_Free(name);
            Esys_Free(qualified_name);
            ret = -EKEYREJECTED;
            goto out;
        }

        uint8_t tpm_point[TPM2_ECC256_POINT_BYTES];
        memcpy(tpm_point, out_public->publicArea.unique.ecc.x.buffer, 32);
        memcpy(tpm_point + 32, out_public->publicArea.unique.ecc.y.buffer, 32);

        if (pinned_key.point_len > 0) {
            if (CRYPTO_memcmp(tpm_point, pinned_key.point, TPM2_ECC256_POINT_BYTES) != 0) {
                syslog(LOG_ERR, "verify_and_pin_tpm_key: TPM public key mismatch for handle 0x%08x", cached_handle);
                fprintf(stderr, "Error: TPM handle 0x%08x public key does not match tpm_pubkey %s.\n",
                        cached_handle, cached_pubkey ? cached_pubkey : "<unknown>");
                Esys_Free(out_public);
                Esys_Free(name);
                Esys_Free(qualified_name);
                ret = -EKEYREJECTED;
                goto out;
            }
        } else {
            memcpy(pinned_key.point, tpm_point, TPM2_ECC256_POINT_BYTES);
            pinned_key.point_len = TPM2_ECC256_POINT_BYTES;
        }

        unsigned int dlen = 0;
        if (EVP_Digest(pinned_key.point, sizeof(pinned_key.point), pinned_key.key_id, &dlen, EVP_sha256(), NULL) != 1 || dlen != 32) {
            Esys_Free(out_public);
            Esys_Free(name);
            Esys_Free(qualified_name);
            ret = -EIO;
            goto out;
        }

        if (name->size == 0 || name->size > sizeof(pinned_key.name.name)) {
            Esys_Free(out_public);
            Esys_Free(name);
            Esys_Free(qualified_name);
            ret = -EKEYREJECTED;
            goto out;
        }

        pinned_key.name = *name;
        Esys_Free(out_public);
        Esys_Free(name);
        Esys_Free(qualified_name);
    }

    TPM2B_NAME *tr_name = NULL;
    TSS2_RC rc = Esys_TR_GetName(esys_ctx, key_handle, &tr_name);
    if (rc != TSS2_RC_SUCCESS || !tr_name) {
        syslog(LOG_ERR, "verify_and_pin_tpm_key: Esys_TR_GetName failed: %s (0x%x)", Tss2_RC_Decode(rc), rc);
        Esys_Free(tr_name);
        ret = -ENODEV;
        goto out;
    }

    if (tr_name->size != pinned_key.name.size ||
        CRYPTO_memcmp(tr_name->name, pinned_key.name.name, pinned_key.name.size) != 0) {
        syslog(LOG_ERR, "verify_and_pin_tpm_key: TPM object Name mismatch for handle 0x%08x", cached_handle);
        Esys_Free(tr_name);
        ret = -EKEYREJECTED;
        goto out;
    }
    Esys_Free(tr_name);

out:
    pthread_mutex_unlock(&pinned_key.lock);
    return ret;
}

int tpm_init(const char *tcti, uint32_t handle, const char *pubkey_path) {
    init_secure_mem();

    pthread_mutex_lock(&pinned_key.lock);
    OPENSSL_cleanse(pinned_key.point, sizeof(pinned_key.point));
    OPENSSL_cleanse(pinned_key.key_id, sizeof(pinned_key.key_id));
    pinned_key.point_len = 0;
    memset(&pinned_key.name, 0, sizeof(pinned_key.name));
    __atomic_store_n(&pinned_key.session_aes_bits, 0, __ATOMIC_RELEASE);

    if (cached_tcti) {
        free(cached_tcti);
    }
    cached_tcti = tcti ? strdup(tcti) : strdup("device:/dev/tpmrm0");
    cached_handle = handle;

    if (cached_pubkey) {
        free(cached_pubkey);
        cached_pubkey = NULL;
    }
    if (pubkey_path) {
        cached_pubkey = strdup(pubkey_path);
        EVP_PKEY *pkey = load_ecc_pubkey_evp(cached_pubkey, 1, pinned_key.point);
        if (!pkey) {
            pthread_mutex_unlock(&pinned_key.lock);
            return -1;
        }
        pinned_key.point_len = TPM2_ECC256_POINT_BYTES;
        unsigned int dlen = 0;
        EVP_Digest(pinned_key.point, sizeof(pinned_key.point), pinned_key.key_id, &dlen, EVP_sha256(), NULL);
        EVP_PKEY_free(pkey);
    }
    pthread_mutex_unlock(&pinned_key.lock);

    return 0;
}

int tpm_check_health(void) {
    TSS2_RC rc;
    TSS2_TCTI_CONTEXT *tcti_ctx = NULL;
    ESYS_CONTEXT *esys_ctx = NULL;
    ESYS_TR key_handle = ESYS_TR_NONE;
    int ret_err = 0;

    const char *tcti_str = cached_tcti ? cached_tcti : "device:/dev/tpmrm0";

    rc = Tss2_TctiLdr_Initialize(tcti_str, &tcti_ctx);
    if (rc != TSS2_RC_SUCCESS) {
        syslog(LOG_ERR, "tpm_check_health: Tss2_TctiLdr_Initialize failed: %s (0x%x)", Tss2_RC_Decode(rc), rc);
        fprintf(stderr, "Failed to initialize TCTI: %s (0x%x)\n", Tss2_RC_Decode(rc), rc);
        return -ENODEV;
    }

    rc = Esys_Initialize(&esys_ctx, tcti_ctx, NULL);
    if (rc != TSS2_RC_SUCCESS) {
        syslog(LOG_ERR, "tpm_check_health: Esys_Initialize failed: %s (0x%x)", Tss2_RC_Decode(rc), rc);
        fprintf(stderr, "Failed to initialize ESYS: %s (0x%x)\n", Tss2_RC_Decode(rc), rc);
        Tss2_TctiLdr_Finalize(&tcti_ctx);
        return -ENODEV;
    }
    Esys_SetTimeout(esys_ctx, TPM_TIMEOUT_MS);

    TPMI_YES_NO more_data = 0;
    TPMS_CAPABILITY_DATA *cap_data = NULL;

    rc = Esys_GetCapability(
        esys_ctx,
        ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
        TPM2_CAP_TPM_PROPERTIES,
        TPM2_PT_LOCKOUT_COUNTER,
        4,
        &more_data,
        &cap_data
    );

    if (rc != TSS2_RC_SUCCESS) {
        syslog(LOG_ERR, "tpm_check_health: Esys_GetCapability failed: %s (0x%x)", Tss2_RC_Decode(rc), rc);
        fprintf(stderr, "Esys_GetCapability failed: %s (0x%x)\n", Tss2_RC_Decode(rc), rc);
        if (rc == TSS2_ESYS_RC_IO_ERROR || rc == TSS2_TCTI_RC_IO_ERROR || rc == TSS2_TCTI_RC_NO_CONNECTION) {
            ret_err = -ETIMEDOUT;
        } else {
            ret_err = -ENODEV;
        }
        goto out;
    }

    uint32_t lockout_counter = 0;
    uint32_t max_auth_fail = 0;

    if (cap_data) {
        TPML_TAGGED_TPM_PROPERTY *props = &cap_data->data.tpmProperties;
        for (uint32_t i = 0; i < props->count; i++) {
            if (props->tpmProperty[i].property == TPM2_PT_LOCKOUT_COUNTER) {
                lockout_counter = props->tpmProperty[i].value;
            } else if (props->tpmProperty[i].property == TPM2_PT_MAX_AUTH_FAIL) {
                max_auth_fail = props->tpmProperty[i].value;
            }
        }
        Esys_Free(cap_data);
    }

    if (max_auth_fail > 0 && lockout_counter >= max_auth_fail) {
        syslog(LOG_ERR, "tpm_check_health: TPM is in lockout mode (lockout_counter=%u, max_auth_fail=%u)", lockout_counter, max_auth_fail);
        fprintf(stderr, "Error: TPM is in lockout mode (failed tries: %u, max allowed: %u). Reads will fail.\n", lockout_counter, max_auth_fail);
        ret_err = -EKEYREJECTED;
        goto out;
    }

    rc = Esys_TR_FromTPMPublic(esys_ctx, cached_handle,
                               ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                               &key_handle);
    if (rc != TSS2_RC_SUCCESS) {
        syslog(LOG_ERR, "tpm_check_health: Esys_TR_FromTPMPublic failed for handle 0x%08x: %s (0x%x)",
               cached_handle, Tss2_RC_Decode(rc), rc);
        fprintf(stderr, "Failed to load TPM handle 0x%08x: %s (0x%x)\n",
               cached_handle, Tss2_RC_Decode(rc), rc);
        ret_err = -ENODEV;
        goto out;
    }

    ret_err = verify_and_pin_tpm_key(esys_ctx, key_handle);
    Esys_TR_Close(esys_ctx, &key_handle);

out:
    Esys_Finalize(&esys_ctx);
    Tss2_TctiLdr_Finalize(&tcti_ctx);
    return ret_err;
}

int tpm_ecdh_zgen(const uint8_t eph_pubkey[TPM2_ECC256_POINT_BYTES], uint8_t shared_z_out[32]) {
    if (!eph_pubkey || !shared_z_out) {
        return -EINVAL;
    }

    TSS2_RC rc;
    TSS2_TCTI_CONTEXT *tcti_ctx = NULL;
    ESYS_CONTEXT *esys_ctx = NULL;
    ESYS_TR key_handle = ESYS_TR_NONE;
    ESYS_TR session_handle = ESYS_TR_NONE;
    TPM2B_ECC_POINT in_point = {
        .size = sizeof(TPMS_ECC_POINT),
        .point = {
            .x = { .size = 32 },
            .y = { .size = 32 }
        }
    };
    TPM2B_ECC_POINT *out_point = NULL;
    int ret_err = 0;
    int session_need_flush = 0;

    memcpy(in_point.point.x.buffer, eph_pubkey, 32);
    memcpy(in_point.point.y.buffer, eph_pubkey + 32, 32);

    uint16_t cached_bits = __atomic_load_n(&pinned_key.session_aes_bits, __ATOMIC_ACQUIRE);
    uint16_t aes_bits = cached_bits ? cached_bits : 256;
    TPMT_SYM_DEF symmetric = {
        .algorithm = TPM2_ALG_AES,
        .keyBits = { .aes = aes_bits },
        .mode = { .aes = TPM2_ALG_CFB }
    };
    TPMA_SESSION session_attrs = TPMA_SESSION_DECRYPT | TPMA_SESSION_ENCRYPT;

    const char *tcti_str = cached_tcti ? cached_tcti : "device:/dev/tpmrm0";

    rc = Tss2_TctiLdr_Initialize(tcti_str, &tcti_ctx);
    if (rc != TSS2_RC_SUCCESS) {
        syslog(LOG_ERR, "tpm_ecdh_zgen: Tss2_TctiLdr_Initialize failed: %s (0x%x)", Tss2_RC_Decode(rc), rc);
        return -ENODEV;
    }

    rc = Esys_Initialize(&esys_ctx, tcti_ctx, NULL);
    if (rc != TSS2_RC_SUCCESS) {
        syslog(LOG_ERR, "tpm_ecdh_zgen: Esys_Initialize failed: %s (0x%x)", Tss2_RC_Decode(rc), rc);
        ret_err = -ENODEV;
        goto out_tcti;
    }
    Esys_SetTimeout(esys_ctx, TPM_TIMEOUT_MS);

    rc = Esys_TR_FromTPMPublic(esys_ctx, cached_handle,
                               ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                               &key_handle);
    if (rc != TSS2_RC_SUCCESS) {
        syslog(LOG_ERR, "tpm_ecdh_zgen: Esys_TR_FromTPMPublic failed for handle 0x%08x: %s (0x%x)", cached_handle, Tss2_RC_Decode(rc), rc);
        if (rc == TSS2_ESYS_RC_IO_ERROR || rc == TSS2_TCTI_RC_IO_ERROR || rc == TSS2_TCTI_RC_NO_CONNECTION) {
            ret_err = -ETIMEDOUT;
        } else if (rc == TSS2_ESYS_RC_TRY_AGAIN || rc == TSS2_TCTI_RC_TRY_AGAIN) {
            ret_err = -EAGAIN;
        } else {
            ret_err = -ENODEV;
        }
        goto out_esys;
    }

    ret_err = verify_and_pin_tpm_key(esys_ctx, key_handle);
    if (ret_err != 0) {
        goto out_key;
    }

    rc = Esys_StartAuthSession(esys_ctx, key_handle, ESYS_TR_NONE,
                               ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                               NULL, TPM2_SE_HMAC, &symmetric, TPM2_ALG_SHA256,
                               &session_handle);
    if (rc != TSS2_RC_SUCCESS && aes_bits == 256) {
        TSS2_RC_INFO rc_info;
        Tss2_RC_DecodeInfo(rc, &rc_info);
        TSS2_RC base_rc = (rc & TPM2_RC_FMT1) ? (TPM2_RC_FMT1 | (rc & 0x03F)) : rc;
        int is_unsupported_cipher = (rc_info.error == TPM2_RC_SYMMETRIC ||
                                     rc_info.error == TPM2_RC_KEY_SIZE ||
                                     rc_info.error == TPM2_RC_VALUE ||
                                     rc_info.error == TPM2_RC_MODE ||
                                     base_rc == TPM2_RC_SYMMETRIC ||
                                     base_rc == TPM2_RC_KEY_SIZE ||
                                     base_rc == TPM2_RC_VALUE ||
                                     base_rc == TPM2_RC_MODE);
        if (is_unsupported_cipher) {
            /* Discrete TPMs often support only 128-bit AES for transport auth sessions */
            syslog(LOG_WARNING, "TPM does not support AES-256 parameter encryption (0x%x); falling back to AES-128", rc);
            symmetric.keyBits.aes = 128;
            rc = Esys_StartAuthSession(esys_ctx, key_handle, ESYS_TR_NONE,
                                       ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                                       NULL, TPM2_SE_HMAC, &symmetric, TPM2_ALG_SHA256,
                                       &session_handle);
            if (rc == TSS2_RC_SUCCESS) {
                __atomic_store_n(&pinned_key.session_aes_bits, 128, __ATOMIC_RELEASE);
            }
        }
    } else if (rc == TSS2_RC_SUCCESS && cached_bits == 0) {
        __atomic_store_n(&pinned_key.session_aes_bits, 256, __ATOMIC_RELEASE);
    }
    if (rc != TSS2_RC_SUCCESS) {
        syslog(LOG_ERR, "tpm_ecdh_zgen: Esys_StartAuthSession failed: %s (0x%x)", Tss2_RC_Decode(rc), rc);
        if (rc == TSS2_ESYS_RC_IO_ERROR || rc == TSS2_TCTI_RC_IO_ERROR || rc == TSS2_TCTI_RC_NO_CONNECTION) {
            ret_err = -ETIMEDOUT;
        } else if (rc == TSS2_ESYS_RC_TRY_AGAIN || rc == TSS2_TCTI_RC_TRY_AGAIN) {
            ret_err = -EAGAIN;
        } else {
            ret_err = -EACCES;
        }
        goto out_key;
    }
    session_need_flush = 1;

    rc = Esys_TRSess_SetAttributes(esys_ctx, session_handle, session_attrs, 0xff);
    if (rc != TSS2_RC_SUCCESS) {
        syslog(LOG_ERR, "tpm_ecdh_zgen: Esys_TRSess_SetAttributes failed: %s (0x%x)", Tss2_RC_Decode(rc), rc);
        if (rc == TSS2_ESYS_RC_IO_ERROR || rc == TSS2_TCTI_RC_IO_ERROR || rc == TSS2_TCTI_RC_NO_CONNECTION) {
            ret_err = -ETIMEDOUT;
        } else {
            ret_err = -EACCES;
        }
        goto out_session;
    }

    rc = Esys_ECDH_ZGen(esys_ctx, key_handle,
                        session_handle, ESYS_TR_NONE, ESYS_TR_NONE,
                        &in_point, &out_point);

    if (rc != TSS2_RC_SUCCESS || !out_point) {
        syslog(LOG_ERR, "tpm_ecdh_zgen: Esys_ECDH_ZGen failed: %s (0x%x)", Tss2_RC_Decode(rc), rc);
        TSS2_RC_INFO rc_info;
        Tss2_RC_DecodeInfo(rc, &rc_info);
        TSS2_RC base_rc = (rc & TPM2_RC_FMT1) ? (TPM2_RC_FMT1 | (rc & 0x03F)) : rc;
        if (rc_info.error == TPM2_RC_AUTH_FAIL || rc_info.error == TPM2_RC_LOCKOUT ||
            base_rc == TPM2_RC_AUTH_FAIL || base_rc == TPM2_RC_LOCKOUT) {
            ret_err = -EKEYREJECTED;
        } else if (rc_info.error == TPM2_RC_RETRY || rc_info.error == TPM2_RC_OBJECT_MEMORY || rc_info.error == TPM2_RC_SESSION_MEMORY ||
                   rc == TSS2_ESYS_RC_TRY_AGAIN || rc == TSS2_TCTI_RC_TRY_AGAIN) {
            ret_err = -EAGAIN;
        } else if (rc == TSS2_ESYS_RC_IO_ERROR || rc == TSS2_TCTI_RC_IO_ERROR || rc == TSS2_TCTI_RC_NO_CONNECTION) {
            ret_err = -ETIMEDOUT;
        } else {
            ret_err = -EIO;
        }
        goto out_session;
    }
    session_need_flush = 0;

    if (out_point->point.x.size != 32) {
        ret_err = -EBADMSG;
        goto out_pt;
    }

    memcpy(shared_z_out, out_point->point.x.buffer, 32);

out_pt:
    if (out_point) {
        OPENSSL_cleanse(out_point, sizeof(*out_point));
        Esys_Free(out_point);
    }
out_session:
    if (session_need_flush && session_handle != ESYS_TR_NONE) {
        Esys_FlushContext(esys_ctx, session_handle);
    }
out_key:
    Esys_TR_Close(esys_ctx, &key_handle);
out_esys:
    Esys_Finalize(&esys_ctx);
out_tcti:
    Tss2_TctiLdr_Finalize(&tcti_ctx);
    return ret_err;
}

int tpm_get_key_id(uint8_t key_id_out[32]) {
    if (!key_id_out) {
        return -EINVAL;
    }
    pthread_mutex_lock(&pinned_key.lock);
    if (pinned_key.point_len == 0) {
        pthread_mutex_unlock(&pinned_key.lock);
        if (tpm_check_health() != 0) {
            return -ENODEV;
        }
        pthread_mutex_lock(&pinned_key.lock);
        if (pinned_key.point_len == 0) {
            pthread_mutex_unlock(&pinned_key.lock);
            return -ENODEV;
        }
    }
    memcpy(key_id_out, pinned_key.key_id, 32);
    pthread_mutex_unlock(&pinned_key.lock);
    return 0;
}

void tpm_cleanup(void) {
    pthread_mutex_lock(&pinned_key.lock);
    OPENSSL_cleanse(pinned_key.point, sizeof(pinned_key.point));
    OPENSSL_cleanse(pinned_key.key_id, sizeof(pinned_key.key_id));
    pinned_key.point_len = 0;
    OPENSSL_cleanse(&pinned_key.name, sizeof(pinned_key.name));
    pinned_key.name.size = 0;
    __atomic_store_n(&pinned_key.session_aes_bits, 0, __ATOMIC_RELEASE);

    if (cached_tcti) {
        free(cached_tcti);
        cached_tcti = NULL;
    }
    cached_handle = 0;
    if (cached_pubkey) {
        free(cached_pubkey);
        cached_pubkey = NULL;
    }
    pthread_mutex_unlock(&pinned_key.lock);
}

int tpm_setup_key(const char *tcti, uint32_t handle, const char *owner_auth, const char *out_pubkey_path) {
    if (!out_pubkey_path || *out_pubkey_path == '\0') {
        fprintf(stderr, "Error: Output public key path is required.\n");
        return -EINVAL;
    }

    if (handle < 0x81000000UL || handle > 0x81FFFFFFUL) {
        fprintf(stderr, "Error: Invalid TPM handle 0x%08x (must be in range 0x81000000 - 0x81FFFFFF).\n", handle);
        return -EINVAL;
    }

    const char *tcti_str = tcti ? tcti : "device:/dev/tpmrm0";
    if (!validate_tcti(tcti_str)) {
        fprintf(stderr, "Error: Invalid or disallowed TCTI configuration '%s'.\n", tcti_str);
        return -EINVAL;
    }

    init_secure_mem();

    TSS2_RC rc;
    TSS2_TCTI_CONTEXT *tcti_ctx = NULL;
    ESYS_CONTEXT *esys_ctx = NULL;

    rc = Tss2_TctiLdr_Initialize(tcti_str, &tcti_ctx);
    if (rc != TSS2_RC_SUCCESS) {
        syslog(LOG_ERR, "tpm_setup_key: Tss2_TctiLdr_Initialize failed: %s (0x%x)", Tss2_RC_Decode(rc), rc);
        fprintf(stderr, "Error: Failed to connect to TPM (TCTI '%s'): %s (0x%x)\n", tcti_str, Tss2_RC_Decode(rc), rc);
        return -ENODEV;
    }

    rc = Esys_Initialize(&esys_ctx, tcti_ctx, NULL);
    if (rc != TSS2_RC_SUCCESS) {
        syslog(LOG_ERR, "tpm_setup_key: Esys_Initialize failed: %s (0x%x)", Tss2_RC_Decode(rc), rc);
        fprintf(stderr, "Error: Failed to initialize ESYS context: %s (0x%x)\n", Tss2_RC_Decode(rc), rc);
        Tss2_TctiLdr_Finalize(&tcti_ctx);
        return -ENODEV;
    }
    Esys_SetTimeout(esys_ctx, TPM_TIMEOUT_MS);

    // Set Owner authorization if provided
    TPM2B_AUTH auth_val = {0};
    if (owner_auth && *owner_auth) {
        size_t auth_len = strlen(owner_auth);
        if (auth_len > sizeof(auth_val.buffer)) {
            fprintf(stderr, "Error: Owner authorization string is too long (max %zu bytes).\n", sizeof(auth_val.buffer));
            Esys_Finalize(&esys_ctx);
            Tss2_TctiLdr_Finalize(&tcti_ctx);
            return -EINVAL;
        }
        auth_val.size = (uint16_t)auth_len;
        memcpy(auth_val.buffer, owner_auth, auth_len);
    }
    rc = Esys_TR_SetAuth(esys_ctx, ESYS_TR_RH_OWNER, &auth_val);
    OPENSSL_cleanse(&auth_val, sizeof(auth_val));
    if (rc != TSS2_RC_SUCCESS) {
        syslog(LOG_ERR, "tpm_setup_key: Esys_TR_SetAuth failed: %s (0x%x)", Tss2_RC_Decode(rc), rc);
        fprintf(stderr, "Error: Failed to set Owner authorization: %s (0x%x)\n", Tss2_RC_Decode(rc), rc);
        Esys_Finalize(&esys_ctx);
        Tss2_TctiLdr_Finalize(&tcti_ctx);
        return -EPERM;
    }

    // Probe persistent handle
    TPMS_CAPABILITY_DATA *cap_data = NULL;
    TPMI_YES_NO more_data = 0;
    rc = Esys_GetCapability(esys_ctx, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                            TPM2_CAP_HANDLES, handle, 1, &more_data, &cap_data);
    if (rc != TSS2_RC_SUCCESS) {
        syslog(LOG_ERR, "tpm_setup_key: Esys_GetCapability failed for handle 0x%08x: %s (0x%x)", handle, Tss2_RC_Decode(rc), rc);
        fprintf(stderr, "Error: Failed to query TPM capabilities: %s (0x%x)\n", Tss2_RC_Decode(rc), rc);
        Esys_Finalize(&esys_ctx);
        Tss2_TctiLdr_Finalize(&tcti_ctx);
        return -ENODEV;
    }

    int handle_exists = (cap_data && cap_data->data.handles.count > 0 && cap_data->data.handles.handle[0] == handle);
    Esys_Free(cap_data);

    if (handle_exists) {
        ESYS_TR key_tr = ESYS_TR_NONE;
        rc = Esys_TR_FromTPMPublic(esys_ctx, handle, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &key_tr);
        if (rc != TSS2_RC_SUCCESS) {
            syslog(LOG_ERR, "tpm_setup_key: Esys_TR_FromTPMPublic failed for handle 0x%08x: %s (0x%x)", handle, Tss2_RC_Decode(rc), rc);
            fprintf(stderr, "Error: Failed to reference existing TPM handle 0x%08x: %s (0x%x)\n", handle, Tss2_RC_Decode(rc), rc);
            Esys_Finalize(&esys_ctx);
            Tss2_TctiLdr_Finalize(&tcti_ctx);
            return -ENODEV;
        }

        TPM2B_PUBLIC *out_public = NULL;
        TPM2B_NAME *out_name = NULL;
        rc = Esys_ReadPublic(esys_ctx, key_tr, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &out_public, &out_name, NULL);
        Esys_TR_Close(esys_ctx, &key_tr);

        if (rc != TSS2_RC_SUCCESS || !out_public) {
            syslog(LOG_ERR, "tpm_setup_key: Esys_ReadPublic failed for handle 0x%08x: %s (0x%x)", handle, Tss2_RC_Decode(rc), rc);
            fprintf(stderr, "Error: Failed to read public area of TPM handle 0x%08x: %s (0x%x)\n", handle, Tss2_RC_Decode(rc), rc);
            Esys_Free(out_public);
            Esys_Free(out_name);
            Esys_Finalize(&esys_ctx);
            Tss2_TctiLdr_Finalize(&tcti_ctx);
            return -ENODEV;
        }

        TPMA_OBJECT req_attrs = TPMA_OBJECT_FIXEDTPM |
                                TPMA_OBJECT_FIXEDPARENT |
                                TPMA_OBJECT_SENSITIVEDATAORIGIN |
                                TPMA_OBJECT_DECRYPT |
                                TPMA_OBJECT_NODA;

        int is_valid = 1;
        if (out_public->publicArea.type != TPM2_ALG_ECC ||
            out_public->publicArea.parameters.eccDetail.curveID != TPM2_ECC_NIST_P256) {
            is_valid = 0;
        }
        if ((out_public->publicArea.objectAttributes & req_attrs) != req_attrs) {
            is_valid = 0;
        }
        if (out_public->publicArea.objectAttributes & TPMA_OBJECT_RESTRICTED) {
            is_valid = 0;
        }
        if (out_public->publicArea.unique.ecc.x.size != 32 ||
            out_public->publicArea.unique.ecc.y.size != 32) {
            is_valid = 0;
        }

        if (!is_valid) {
            Esys_Free(out_public);
            Esys_Free(out_name);
            Esys_Finalize(&esys_ctx);
            Tss2_TctiLdr_Finalize(&tcti_ctx);

            fprintf(stderr,
                    "Error: TPM handle 0x%08x is already occupied by an incompatible object.\n"
                    "cred-decrypt will never evict an existing key automatically.\n"
                    "To use this handle, an administrator must manually evict it:\n"
                    "  tpm2_evictcontrol -C o -c 0x%08x\n",
                    handle, handle);
            return -EEXIST;
        }

        uint8_t point[TPM2_ECC256_POINT_BYTES];
        memcpy(point, out_public->publicArea.unique.ecc.x.buffer, 32);
        memcpy(point + 32, out_public->publicArea.unique.ecc.y.buffer, 32);
        Esys_Free(out_public);
        Esys_Free(out_name);

        Esys_Finalize(&esys_ctx);
        Tss2_TctiLdr_Finalize(&tcti_ctx);

        int exp_res = export_ecc_pubkey_pem(point, out_pubkey_path);
        if (exp_res == 1) {
            printf("TPM handle 0x%08x is already provisioned and public key matches %s. Nothing to do.\n",
                   handle, out_pubkey_path);
            return 0;
        } else if (exp_res == 0) {
            printf("TPM handle 0x%08x is already provisioned with a valid ECC key. Public key exported to %s.\n",
                   handle, out_pubkey_path);
            return 0;
        } else if (exp_res == -EEXIST) {
            fprintf(stderr,
                    "Error: Public key file '%s' already exists and differs from the key in TPM handle 0x%08x.\n"
                    "cred-decrypt will not overwrite existing files. Please inspect and remove it manually if intended.\n",
                    out_pubkey_path, handle);
            return -EEXIST;
        } else {
            fprintf(stderr, "Error: Failed to export public key to '%s': %s\n", out_pubkey_path, strerror(-exp_res));
            return exp_res;
        }
    }

    // Handle is empty: check if output file already exists before touching TPM
    if (access(out_pubkey_path, F_OK) == 0) {
        fprintf(stderr,
                "Error: Destination file '%s' already exists, but TPM handle 0x%08x is not provisioned.\n"
                "Refusing to generate a new key over an existing public key file.\n"
                "Please remove or rename '%s' manually.\n",
                out_pubkey_path, handle, out_pubkey_path);
        Esys_Finalize(&esys_ctx);
        Tss2_TctiLdr_Finalize(&tcti_ctx);
        return -EEXIST;
    }

    // Step 1: Create Primary Storage Root Key (SRK)
    TPM2B_SENSITIVE_CREATE in_sensitive = {0};
    TPM2B_DATA outside_info = { .size = 0 };
    TPML_PCR_SELECTION creation_pcr = { .count = 0 };

    TPM2B_PUBLIC primary_in_public = {0};
    primary_in_public.publicArea.type = TPM2_ALG_ECC;
    primary_in_public.publicArea.nameAlg = TPM2_ALG_SHA256;
    primary_in_public.publicArea.objectAttributes = TPMA_OBJECT_RESTRICTED |
                                                   TPMA_OBJECT_DECRYPT |
                                                   TPMA_OBJECT_FIXEDTPM |
                                                   TPMA_OBJECT_FIXEDPARENT |
                                                   TPMA_OBJECT_SENSITIVEDATAORIGIN |
                                                   TPMA_OBJECT_USERWITHAUTH;
    primary_in_public.publicArea.parameters.eccDetail.symmetric.algorithm = TPM2_ALG_AES;
    primary_in_public.publicArea.parameters.eccDetail.symmetric.keyBits.aes = 128;
    primary_in_public.publicArea.parameters.eccDetail.symmetric.mode.aes = TPM2_ALG_CFB;
    primary_in_public.publicArea.parameters.eccDetail.scheme.scheme = TPM2_ALG_NULL;
    primary_in_public.publicArea.parameters.eccDetail.curveID = TPM2_ECC_NIST_P256;
    primary_in_public.publicArea.parameters.eccDetail.kdf.scheme = TPM2_ALG_NULL;

    ESYS_TR primary_handle = ESYS_TR_NONE;
    TPM2B_PUBLIC *primary_out_public = NULL;

    rc = Esys_CreatePrimary(esys_ctx, ESYS_TR_RH_OWNER, ESYS_TR_PASSWORD,
                            ESYS_TR_NONE, ESYS_TR_NONE,
                            &in_sensitive, &primary_in_public,
                            &outside_info, &creation_pcr,
                            &primary_handle, &primary_out_public, NULL, NULL, NULL);
    if (rc != TSS2_RC_SUCCESS) {
        syslog(LOG_ERR, "tpm_setup_key: Esys_CreatePrimary failed: %s (0x%x)", Tss2_RC_Decode(rc), rc);
        fprintf(stderr, "Error: Failed to create primary storage key in TPM: %s (0x%x)\n", Tss2_RC_Decode(rc), rc);
        Esys_Finalize(&esys_ctx);
        Tss2_TctiLdr_Finalize(&tcti_ctx);
        return -EIO;
    }
    Esys_Free(primary_out_public);

    // Step 2: Create child ECC decryption key
    TPM2B_PUBLIC child_in_public = {0};
    child_in_public.publicArea.type = TPM2_ALG_ECC;
    child_in_public.publicArea.nameAlg = TPM2_ALG_SHA256;
    child_in_public.publicArea.objectAttributes = TPMA_OBJECT_DECRYPT |
                                                 TPMA_OBJECT_FIXEDTPM |
                                                 TPMA_OBJECT_FIXEDPARENT |
                                                 TPMA_OBJECT_SENSITIVEDATAORIGIN |
                                                 TPMA_OBJECT_USERWITHAUTH |
                                                 TPMA_OBJECT_NODA;
    child_in_public.publicArea.parameters.eccDetail.symmetric.algorithm = TPM2_ALG_NULL;
    child_in_public.publicArea.parameters.eccDetail.scheme.scheme = TPM2_ALG_NULL;
    child_in_public.publicArea.parameters.eccDetail.curveID = TPM2_ECC_NIST_P256;
    child_in_public.publicArea.parameters.eccDetail.kdf.scheme = TPM2_ALG_NULL;

    TPM2B_PRIVATE *out_private = NULL;
    TPM2B_PUBLIC *out_child_public = NULL;

    rc = Esys_Create(esys_ctx, primary_handle, ESYS_TR_PASSWORD,
                     ESYS_TR_NONE, ESYS_TR_NONE,
                     &in_sensitive, &child_in_public,
                     &outside_info, &creation_pcr,
                     &out_private, &out_child_public, NULL, NULL, NULL);
    if (rc != TSS2_RC_SUCCESS) {
        syslog(LOG_ERR, "tpm_setup_key: Esys_Create failed: %s (0x%x)", Tss2_RC_Decode(rc), rc);
        fprintf(stderr, "Error: Failed to create ECC decryption key in TPM: %s (0x%x)\n", Tss2_RC_Decode(rc), rc);
        Esys_FlushContext(esys_ctx, primary_handle);
        Esys_Finalize(&esys_ctx);
        Tss2_TctiLdr_Finalize(&tcti_ctx);
        return -EIO;
    }

    // Step 3: Load child key
    ESYS_TR child_handle = ESYS_TR_NONE;
    rc = Esys_Load(esys_ctx, primary_handle, ESYS_TR_PASSWORD,
                   ESYS_TR_NONE, ESYS_TR_NONE,
                   out_private, out_child_public, &child_handle);
    if (rc != TSS2_RC_SUCCESS) {
        syslog(LOG_ERR, "tpm_setup_key: Esys_Load failed: %s (0x%x)", Tss2_RC_Decode(rc), rc);
        fprintf(stderr, "Error: Failed to load ECC decryption key into TPM: %s (0x%x)\n", Tss2_RC_Decode(rc), rc);
        Esys_Free(out_private);
        Esys_Free(out_child_public);
        Esys_FlushContext(esys_ctx, primary_handle);
        Esys_Finalize(&esys_ctx);
        Tss2_TctiLdr_Finalize(&tcti_ctx);
        return -EIO;
    }

    uint8_t point[TPM2_ECC256_POINT_BYTES];
    memcpy(point, out_child_public->publicArea.unique.ecc.x.buffer, 32);
    memcpy(point + 32, out_child_public->publicArea.unique.ecc.y.buffer, 32);

    // Step 4: Persist child key to requested NV handle
    ESYS_TR persistent_handle = ESYS_TR_NONE;
    rc = Esys_EvictControl(esys_ctx, ESYS_TR_RH_OWNER, child_handle,
                           ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
                           handle, &persistent_handle);
    if (rc != TSS2_RC_SUCCESS) {
        syslog(LOG_ERR, "tpm_setup_key: Esys_EvictControl failed: %s (0x%x)", Tss2_RC_Decode(rc), rc);
        fprintf(stderr, "Error: Failed to persist key at TPM handle 0x%08x: %s (0x%x)\n",
                handle, Tss2_RC_Decode(rc), rc);
        Esys_FlushContext(esys_ctx, child_handle);
        Esys_FlushContext(esys_ctx, primary_handle);
        Esys_Free(out_private);
        Esys_Free(out_child_public);
        Esys_Finalize(&esys_ctx);
        Tss2_TctiLdr_Finalize(&tcti_ctx);
        return -EIO;
    }

    // Cleanup handles
    Esys_TR_Close(esys_ctx, &persistent_handle);
    Esys_FlushContext(esys_ctx, child_handle);
    Esys_FlushContext(esys_ctx, primary_handle);
    Esys_Free(out_private);
    Esys_Free(out_child_public);

    Esys_Finalize(&esys_ctx);
    Tss2_TctiLdr_Finalize(&tcti_ctx);

    // Step 5: Export public key to out_pubkey_path
    int exp_res = export_ecc_pubkey_pem(point, out_pubkey_path);
    if (exp_res < 0) {
        fprintf(stderr, "Error: Key was made persistent at TPM handle 0x%08x, but failed to write public key to '%s': %s\n",
                handle, out_pubkey_path, strerror(-exp_res));
        return exp_res;
    }

    printf("Successfully provisioned ECC NIST P-256 decryption key at TPM handle 0x%08x.\n", handle);
    printf("Public key exported to %s.\n", out_pubkey_path);
    return 0;
}
