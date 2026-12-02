#ifndef CRED_FUSE_CRED_SESSION_H
#define CRED_FUSE_CRED_SESSION_H

#include <sys/types.h>
#include <stddef.h>
#include <stdint.h>

#define MAX_SYSTEM_UID 1000
#define UID_COUNTER_SLOTS (MAX_SYSTEM_UID + 1)

/*
 * Opaque handle representing an active credential session held in locked memory.
 */
typedef struct cred_session *cred_session_t;

/*
 * Initialize the credential session manager with the maximum allowed open files per UID.
 * Returns 0 on success, or negative errno on failure.
 */
int cred_session_mgr_init(int max_open_files);

/*
 * Cleanup all session manager state and reset active counters.
 */
void cred_session_mgr_cleanup(void);

/*
 * Acquire a new credential session for a caller UID by decrypting an envelope.
 * Atomically checks and claims a UID slot, allocates locked memory, decrypts
 * the payload, validates size, and returns the session handle.
 *
 * If decryption or size verification fails, all allocated memory is immediately
 * zeroized and freed, the UID slot count is decremented, and negative errno is returned.
 *
 * Returns 0 on success, or negative errno on failure.
 */
int cred_session_acquire(uid_t uid,
                         const uint8_t *enc_data, size_t enc_len,
                         const char *rel_path, mode_t mode,
                         size_t expected_size,
                         cred_session_t *session_out);

/*
 * Read data from an active credential session without copying.
 * Validates session, checks offset bounds, and sets *buf_out to point directly
 * to the locked buffer slice, with *len_out set to the available length.
 *
 * Handles standard POSIX EOF (offset >= length) by setting *buf_out = NULL and *len_out = 0.
 * Returns 0 on success, or negative errno on error (e.g. -EINVAL if off < 0).
 */
int cred_session_read(cred_session_t session, off_t off, size_t size,
                      const void **buf_out, size_t *len_out);

/*
 * Release an active credential session.
 * Guaranteed to zeroize (OPENSSL_cleanse) the plaintext buffer immediately,
 * unlock and free the memory, decrement the caller's UID slot count, and
 * destroy the session object.
 */
void cred_session_release(cred_session_t session);

/*
 * Query active open session count for a given UID.
 */
int cred_session_count_for_uid(uid_t uid);

/*
 * Query total active open sessions across all UIDs.
 */
int cred_session_total_count(void);

/*
 * Helpers for packing/unpacking session handle into FUSE fi->fh (uint64_t).
 */
static inline uint64_t cred_session_to_fh(cred_session_t session) {
    _Static_assert(sizeof(cred_session_t) <= sizeof(uint64_t), "Session pointer must fit in FUSE fh");
    return (uint64_t)(uintptr_t)session;
}

static inline cred_session_t cred_session_from_fh(uint64_t fh) {
    return (cred_session_t)(uintptr_t)fh;
}

#endif /* CRED_FUSE_CRED_SESSION_H */
