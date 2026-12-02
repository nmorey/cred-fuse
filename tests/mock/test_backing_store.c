#define _GNU_SOURCE
#define _DEFAULT_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <endian.h>
#include <ftw.h>

#include "backing_store.h"
#include "inode.h"
#include "envelope.h"
#include "cred_opts.h"

struct cred_fuse_opts global_opts = {0};
int mlockall_active = 0;

static char test_tmpdir[256];

static int unlink_cb(const char *fpath, const struct stat *sb, int typeflag, struct FTW *ftwbuf) {
    (void)sb;
    (void)typeflag;
    (void)ftwbuf;
    return remove(fpath);
}

static void cleanup_tmpdir(void) {
    if (test_tmpdir[0] != '\0') {
        nftw(test_tmpdir, unlink_cb, 64, FTW_DEPTH | FTW_PHYS);
    }
}

static void create_mock_v3_envelope(const char *filepath, uint32_t payload_len, mode_t mode) {
    uint16_t num_recipients = 1;
    size_t header_len = CRED_ENV_V3_FIXED_HDR_SIZE + (num_recipients * sizeof(struct cred_env_v3_recipient));
    uint8_t *buf = calloc(1, header_len + payload_len);
    assert(buf != NULL);

    struct cred_env_hdr *hdr = (struct cred_env_hdr *)buf;
    memcpy(hdr->common.magic, CRED_ENV_MAGIC, CRED_ENV_MAGIC_LEN);
    hdr->common.version = htobe64(CRED_ENV_VERSION_3);
    hdr->v3.recipient_count = htobe16(num_recipients);
    hdr->v3.ciphertext_len = htobe32(payload_len);

    // Fill dummy payload
    memset(buf + header_len, 0x42, payload_len);

    int fd = open(filepath, O_WRONLY | O_CREAT | O_TRUNC, mode);
    assert(fd >= 0);
    ssize_t written = write(fd, buf, header_len + payload_len);
    assert(written == (ssize_t)(header_len + payload_len));
    close(fd);
    free(buf);
}

static int dir_entries_count = 0;
static int test_dir_cb(const char *name, const struct stat *st, off_t next_off, void *user_data) {
    (void)st;
    (void)next_off;
    (void)user_data;
    dir_entries_count++;
    assert(name != NULL);
    return 0;
}

int main(void) {
    printf("=== Running Backing Store Module Unit Tests ===\n");

    // 1. Setup temporary directory
    snprintf(test_tmpdir, sizeof(test_tmpdir), "/tmp/test_bs_XXXXXX");
    char *dir = mkdtemp(test_tmpdir);
    assert(dir != NULL);
    atexit(cleanup_tmpdir);

    // Root of backing store must be 0755
    chmod(test_tmpdir, 0755);

    int root_fd = open(test_tmpdir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    assert(root_fd >= 0);

    // 2. Test initialization and invalid arguments
    assert(backing_store_init(-1, 65536) == -EINVAL);
    assert(backing_store_init(root_fd, 0) == -EINVAL);
    assert(backing_store_init(root_fd, 65536) == 0);
    printf("[PASS] backing_store_init validation\n");

    // 3. Test filename validity
    assert(backing_store_is_valid_name("valid.enc") == 1);
    assert(backing_store_is_valid_name("sub_dir-123.test") == 1);
    assert(backing_store_is_valid_name(".") == 0);
    assert(backing_store_is_valid_name("..") == 0);
    assert(backing_store_is_valid_name("") == 0);
    assert(backing_store_is_valid_name(NULL) == 0);
    assert(backing_store_is_valid_name("bad/slash") == 0);
    assert(backing_store_is_valid_name("bad space") == 0);
    printf("[PASS] backing_store_is_valid_name\n");

    // 4. Create files in backing store
    char valid_file[512];
    snprintf(valid_file, sizeof(valid_file), "%s/secret.enc", test_tmpdir);
    create_mock_v3_envelope(valid_file, 42, 0600);

    char subdir[512];
    snprintf(subdir, sizeof(subdir), "%s/nested", test_tmpdir);
    assert(mkdir(subdir, 0755) == 0);

    char nested_file[512];
    snprintf(nested_file, sizeof(nested_file), "%s/nested/inner.enc", test_tmpdir);
    create_mock_v3_envelope(nested_file, 100, 0640);

    // 5. Test stat_path and Plaintext Size derivation
    struct stat st;
    assert(backing_store_stat_path("secret.enc", &st) == 0);
    assert(S_ISREG(st.st_mode));
    // Plaintext size must be derived (42 bytes), not physical file size (186 + 42 = 228 bytes)!
    assert(st.st_size == 42);
    // Write bits must be sanitized/cleared
    assert((st.st_mode & (S_IWUSR | S_IWGRP | S_IWOTH)) == 0);
    printf("[PASS] backing_store_stat_path (derived Plaintext Size and sanitized mode)\n");

    // Nested file
    assert(backing_store_stat_path("nested/inner.enc", &st) == 0);
    assert(st.st_size == 100);
    assert((st.st_mode & (S_IWUSR | S_IWGRP | S_IWOTH)) == 0);
    printf("[PASS] backing_store_stat_path nested\n");

    // Subdirectory stat
    assert(backing_store_stat_path("nested", &st) == 0);
    assert(S_ISDIR(st.st_mode));
    assert((st.st_mode & (S_IWUSR | S_IWGRP | S_IWOTH)) == 0);
    printf("[PASS] backing_store_stat_path directory\n");

    // Non-existent file
    assert(backing_store_stat_path("nonexistent.enc", &st) == -ENOENT);
    printf("[PASS] backing_store_stat_path non-existent\n");

    // 6. Test lookup & Inode binding
    // Inode 1 is root
    fuse_ino_t child_ino = 0;
    struct stat lookup_st;
    assert(backing_store_lookup(1, "secret.enc", &lookup_st, &child_ino) == 0);
    assert(child_ino >= 2);
    assert(lookup_st.st_size == 42);
    assert(lookup_st.st_ino == child_ino);
    printf("[PASS] backing_store_lookup child file\n");

    fuse_ino_t dir_ino = 0;
    assert(backing_store_lookup(1, "nested", &lookup_st, &dir_ino) == 0);
    assert(dir_ino >= 2);
    assert(S_ISDIR(lookup_st.st_mode));
    printf("[PASS] backing_store_lookup child dir\n");

    // Inode stat
    assert(backing_store_stat_ino(child_ino, &st) == 0);
    assert(st.st_size == 42);
    assert(st.st_ino == child_ino);
    printf("[PASS] backing_store_stat_ino\n");

    // 7. Test read_envelope
    uint8_t *enc_buf = NULL;
    size_t enc_len = 0;
    mode_t file_mode = 0;
    size_t plain_size = 0;
    char *resolved_path = NULL;

    assert(backing_store_read_envelope(child_ino, &enc_buf, &enc_len, &file_mode, &plain_size, &resolved_path) == 0);
    assert(enc_buf != NULL);
    assert(enc_len == (size_t)(CRED_ENV_V3_FIXED_HDR_SIZE + sizeof(struct cred_env_v3_recipient) + 42));
    assert(plain_size == 42);
    assert(file_mode == 0600);
    assert(resolved_path != NULL && strcmp(resolved_path, "secret.enc") == 0);
    // Verify payload bytes
    assert(enc_buf[enc_len - 1] == 0x42);
    free(enc_buf);
    free(resolved_path);
    printf("[PASS] backing_store_read_envelope\n");

    // 8. Test identity tampering detection (-ESTALE)
    // Manually tamper inode identity in table to simulate out-of-band file swap
    set_inode_identity(child_ino, 99999, 88888);
    assert(backing_store_read_envelope(child_ino, &enc_buf, &enc_len, &file_mode, &plain_size, &resolved_path) == -ESTALE);
    printf("[PASS] backing_store_read_envelope detects inode identity mismatch (-ESTALE)\n");

    // Test unrecorded identity fails closed (backing_ino == 0)
    struct stat real_st;
    stat(valid_file, &real_st);
    set_inode_identity(child_ino, real_st.st_dev, 0);
    assert(check_inode_identity(child_ino, real_st.st_dev, real_st.st_ino) == 0);
    assert(backing_store_read_envelope(child_ino, &enc_buf, &enc_len, &file_mode, &plain_size, &resolved_path) == -ESTALE);
    printf("[PASS] backing_store fails closed on unrecorded identity\n");

    // Restore identity for subsequent tests
    set_inode_identity(child_ino, real_st.st_dev, real_st.st_ino);

    // 9. Test permissions enforcement (Reject group/world writable)
    char bad_perms_file[512];
    snprintf(bad_perms_file, sizeof(bad_perms_file), "%s/world_writable.enc", test_tmpdir);
    create_mock_v3_envelope(bad_perms_file, 30, 0666);
    chmod(bad_perms_file, 0666);
    assert(backing_store_stat_path("world_writable.enc", &st) == -EACCES);
    printf("[PASS] backing_store rejects group/world writable files (-EACCES)\n");

    // 10. Test hardlink count enforcement (Reject hardlinks > 1)
    char link_file[512];
    snprintf(link_file, sizeof(link_file), "%s/hardlink.enc", test_tmpdir);
    assert(link(valid_file, link_file) == 0);
    assert(backing_store_stat_path("secret.enc", &st) == -EACCES);
    assert(backing_store_stat_path("hardlink.enc", &st) == -EACCES);
    unlink(link_file);
    // After unlinking, secret.enc nlink is back to 1
    assert(backing_store_stat_path("secret.enc", &st) == 0);
    printf("[PASS] backing_store rejects hardlinks > 1 (-EACCES)\n");

    // 11. Test directory iteration (readdir)
    // Expecting 4 valid entries: ".", "..", "secret.enc", "nested"
    // ("world_writable.enc" must be filtered out due to invalid permissions)
    dir_entries_count = 0;
    assert(backing_store_list_dir(1, 0, test_dir_cb, NULL) == 0);
    assert(dir_entries_count == 4);
    printf("[PASS] backing_store_list_dir (%d entries, world-writable file correctly filtered)\n", dir_entries_count);

    // 12. Test cleanup
    backing_store_cleanup();
    close(root_fd);
    printf("[PASS] backing_store_cleanup\n");

    printf("\nAll Backing Store module unit tests passed successfully!\n");
    return 0;
}
