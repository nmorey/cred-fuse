#define _GNU_SOURCE
#define _DEFAULT_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <errno.h>
#include <unistd.h>

#include "cred_session.h"
#include "secure_mem.h"
#include "envelope.h"
#include "cred_opts.h"

struct cred_fuse_opts global_opts = {0};
int mlockall_active = 0;

/* Weak decrypt_envelope stub for in-process session unit testing */
int decrypt_envelope(const uint8_t *enc_data, size_t enc_len,
                     const char *rel_path, mode_t mode,
                     struct decrypted_node *out) {
    (void)rel_path;
    (void)mode;
    if (!enc_data || enc_len < 4) {
        return -EBADMSG;
    }
    if (memcmp(enc_data, "FAIL", 4) == 0) {
        return -EACCES;
    }

    out->allocated_size = enc_len;
    out->buf = malloc_mlock(enc_len);
    assert(out->buf != NULL);
    memcpy(out->buf, enc_data, enc_len);
    out->len = enc_len;
    return 0;
}

int main(void) {
    printf("=== Running Credential Session Module Unit Tests ===\n");

    // 1. Manager initialization
    assert(cred_session_mgr_init(-1) == -EINVAL);
    assert(cred_session_mgr_init(0) == -EINVAL);
    assert(cred_session_mgr_init(3) == 0);
    assert(cred_session_total_count() == 0);
    printf("[PASS] cred_session_mgr_init validation\n");

    const uint8_t test_data[] = "HELLO_WORLD_CREDENTIAL_DATA";
    size_t test_len = sizeof(test_data);

    // 2. Acquisition
    cred_session_t s1 = NULL;
    assert(cred_session_acquire(100, test_data, test_len, "secret.enc", 0600, test_len, &s1) == 0);
    assert(s1 != NULL);
    assert(cred_session_count_for_uid(100) == 1);
    assert(cred_session_total_count() == 1);
    printf("[PASS] cred_session_acquire success\n");

    // 3. Read slicing and boundary checks
    const void *buf = NULL;
    size_t len = 0;

    // A: Full read from offset 0
    assert(cred_session_read(s1, 0, test_len, &buf, &len) == 0);
    assert(buf != NULL && len == test_len);
    assert(memcmp(buf, test_data, test_len) == 0);

    // B: Partial slice
    assert(cred_session_read(s1, 6, 5, &buf, &len) == 0);
    assert(buf != NULL && len == 5);
    assert(memcmp(buf, "WORLD", 5) == 0);

    // C: Read beyond available (should bound to remaining length)
    assert(cred_session_read(s1, test_len - 4, 100, &buf, &len) == 0);
    assert(buf != NULL && len == 4);

    // D: POSIX EOF (offset >= length)
    assert(cred_session_read(s1, test_len, 10, &buf, &len) == 0);
    assert(buf == NULL && len == 0);

    assert(cred_session_read(s1, test_len + 50, 10, &buf, &len) == 0);
    assert(buf == NULL && len == 0);

    // E: Invalid negative offset
    assert(cred_session_read(s1, -1, 10, &buf, &len) == -EINVAL);

    // F: Null arguments
    assert(cred_session_read(NULL, 0, 10, &buf, &len) == -EIO);
    assert(cred_session_read(s1, 0, 10, NULL, &len) == -EIO);
    assert(cred_session_read(s1, 0, 10, &buf, NULL) == -EIO);
    printf("[PASS] cred_session_read boundaries and zero-copy slicing\n");

    // 4. Handle packing/unpacking helpers
    uint64_t fh = cred_session_to_fh(s1);
    cred_session_t s1_unpacked = cred_session_from_fh(fh);
    assert(s1_unpacked == s1);
    printf("[PASS] cred_session_to_fh / cred_session_from_fh\n");

    // 5. Size verification failure rollback
    cred_session_t s_bad = NULL;
    assert(cred_session_acquire(100, test_data, test_len, "secret.enc", 0600, test_len + 10, &s_bad) == -EBADMSG);
    assert(s_bad == NULL);
    assert(cred_session_count_for_uid(100) == 1); // Counter rolled back cleanly
    printf("[PASS] cred_session_acquire size mismatch rollback (-EBADMSG)\n");

    // 6. Decryption failure rollback
    const uint8_t fail_data[] = "FAIL_TRIGGER";
    assert(cred_session_acquire(100, fail_data, sizeof(fail_data), "secret.enc", 0600, sizeof(fail_data), &s_bad) == -EACCES);
    assert(s_bad == NULL);
    assert(cred_session_count_for_uid(100) == 1); // Counter rolled back cleanly
    printf("[PASS] cred_session_acquire decryption failure rollback (-EACCES)\n");

    // 7. Per-UID quota saturation (-ENFILE)
    // Manager limit is 3. UID 100 currently has 1 open session (s1).
    cred_session_t s2 = NULL, s3 = NULL, s4 = NULL;
    assert(cred_session_acquire(100, test_data, test_len, "secret.enc", 0600, test_len, &s2) == 0);
    assert(cred_session_acquire(100, test_data, test_len, "secret.enc", 0600, test_len, &s3) == 0);
    assert(cred_session_count_for_uid(100) == 3);

    // 4th session for UID 100 must fail with -ENFILE
    assert(cred_session_acquire(100, test_data, test_len, "secret.enc", 0600, test_len, &s4) == -ENFILE);
    assert(s4 == NULL);
    assert(cred_session_count_for_uid(100) == 3);
    printf("[PASS] cred_session_acquire quota saturation (-ENFILE)\n");

    // 8. System UID isolation (UID 200 is independent of UID 100)
    cred_session_t s_other = NULL;
    assert(cred_session_acquire(200, test_data, test_len, "secret.enc", 0600, test_len, &s_other) == 0);
    assert(cred_session_count_for_uid(200) == 1);
    assert(cred_session_count_for_uid(100) == 3);
    assert(cred_session_total_count() == 4);
    printf("[PASS] system UID isolation\n");

    // 9. Non-system UID sharing (UIDs >= 1000 share slot 1000)
    cred_session_t u1 = NULL, u2 = NULL, u3 = NULL, u4 = NULL;
    assert(cred_session_acquire(1001, test_data, test_len, "secret.enc", 0600, test_len, &u1) == 0);
    assert(cred_session_count_for_uid(1001) == 1);
    assert(cred_session_count_for_uid(1002) == 1); // Shares slot!

    assert(cred_session_acquire(1002, test_data, test_len, "secret.enc", 0600, test_len, &u2) == 0);
    assert(cred_session_count_for_uid(1001) == 2);
    assert(cred_session_acquire(2000, test_data, test_len, "secret.enc", 0600, test_len, &u3) == 0);
    assert(cred_session_count_for_uid(2000) == 3);

    // Exceeding non-system shared quota fails
    assert(cred_session_acquire(3000, test_data, test_len, "secret.enc", 0600, test_len, &u4) == -ENFILE);
    printf("[PASS] non-system UID shared slot accounting\n");

    // 10. Release and teardown
    cred_session_release(s1);
    assert(cred_session_count_for_uid(100) == 2);
    cred_session_release(s2);
    cred_session_release(s3);
    assert(cred_session_count_for_uid(100) == 0);

    cred_session_release(s_other);
    assert(cred_session_count_for_uid(200) == 0);

    cred_session_release(u1);
    cred_session_release(u2);
    cred_session_release(u3);
    assert(cred_session_count_for_uid(1001) == 0);
    assert(cred_session_total_count() == 0);
    printf("[PASS] cred_session_release and total counter decrement\n");

    // 11. Cleanup
    cred_session_mgr_cleanup();
    printf("[PASS] cred_session_mgr_cleanup\n");

    printf("\nAll Credential Session module unit tests passed successfully!\n");
    return 0;
}
