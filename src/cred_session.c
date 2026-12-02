#define _GNU_SOURCE
#define _DEFAULT_SOURCE

#include "cred_session.h"
#include "secure_mem.h"
#include "envelope.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <openssl/crypto.h>

struct cred_session {
    struct decrypted_node node;
    uint16_t uid_slot;
};

/*
 * Design note on per-UID open file limits (see ADR 0008):
 * System daemons (UID < MAX_SYSTEM_UID) receive dedicated slots 0..999 to
 * ensure autostart services have guaranteed access to HW-encrypted credentials
 * and cannot starve other services. Non-system users share a single slot.
 * A shared global quota is rejected by design to prevent cross-service DoS.
 */
static int session_max_open_files = 1024;
static int open_files_per_uid[UID_COUNTER_SLOTS];

static inline uint16_t uid_to_slot(uid_t uid) {
    return (uid < MAX_SYSTEM_UID) ? (uint16_t)uid : (uint16_t)MAX_SYSTEM_UID;
}

int cred_session_mgr_init(int max_open_files) {
    if (max_open_files <= 0) {
        return -EINVAL;
    }
    session_max_open_files = max_open_files;
    memset(open_files_per_uid, 0, sizeof(open_files_per_uid));
    return 0;
}

void cred_session_mgr_cleanup(void) {
    memset(open_files_per_uid, 0, sizeof(open_files_per_uid));
    session_max_open_files = 1024;
}

int cred_session_count_for_uid(uid_t uid) {
    uint16_t slot = uid_to_slot(uid);
    return __atomic_load_n(&open_files_per_uid[slot], __ATOMIC_SEQ_CST);
}

int cred_session_total_count(void) {
    int total = 0;
    for (int i = 0; i < UID_COUNTER_SLOTS; i++) {
        total += __atomic_load_n(&open_files_per_uid[i], __ATOMIC_SEQ_CST);
    }
    return total;
}

int cred_session_acquire(uid_t uid,
                         const uint8_t *enc_data, size_t enc_len,
                         const char *rel_path, mode_t mode,
                         size_t expected_size,
                         cred_session_t *session_out) {
    if (!enc_data || enc_len == 0 || !rel_path || !session_out) {
        return -EINVAL;
    }

    uint16_t slot = uid_to_slot(uid);
    int current = __atomic_add_fetch(&open_files_per_uid[slot], 1, __ATOMIC_SEQ_CST);
    if (current > session_max_open_files) {
        __atomic_sub_fetch(&open_files_per_uid[slot], 1, __ATOMIC_SEQ_CST);
        return -ENFILE;
    }

    struct cred_session *s = malloc(sizeof(*s));
    if (!s) {
        __atomic_sub_fetch(&open_files_per_uid[slot], 1, __ATOMIC_SEQ_CST);
        return -ENOMEM;
    }
    memset(s, 0, sizeof(*s));
    s->uid_slot = slot;
    s->node.uid_slot = slot;

    int r = decrypt_envelope(enc_data, enc_len, rel_path, mode, &s->node);
    if (r < 0) {
        free(s);
        __atomic_sub_fetch(&open_files_per_uid[slot], 1, __ATOMIC_SEQ_CST);
        return r;
    }

    if (s->node.len != expected_size) {
        clean_decrypted_node(&s->node);
        free(s);
        __atomic_sub_fetch(&open_files_per_uid[slot], 1, __ATOMIC_SEQ_CST);
        return -EBADMSG;
    }

    *session_out = s;
    return 0;
}

int cred_session_read(cred_session_t session, off_t off, size_t size,
                      const void **buf_out, size_t *len_out) {
    if (!session || !session->node.buf || !buf_out || !len_out) {
        return -EIO;
    }

    if (off < 0) {
        return -EINVAL;
    }

    if ((uint64_t)off >= (uint64_t)session->node.len) {
        *buf_out = NULL;
        *len_out = 0;
        return 0; // POSIX EOF
    }

    size_t avail = session->node.len - (size_t)off;
    if (size > avail) {
        size = avail;
    }

    *buf_out = (const void *)(session->node.buf + off);
    *len_out = size;
    return 0;
}

void cred_session_release(cred_session_t session) {
    if (!session) {
        return;
    }

    uint16_t slot = session->uid_slot;
    clean_decrypted_node(&session->node);
    free(session);
    __atomic_sub_fetch(&open_files_per_uid[slot], 1, __ATOMIC_SEQ_CST);
}
