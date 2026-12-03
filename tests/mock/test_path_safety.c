#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>

#include "path_safety.h"

int main(void) {
    printf("=== Running Path Safety Module Unit Tests ===\n");

    /* 1. Invalid arguments */
    assert(open_no_symlinks(NULL, O_RDONLY) == -1 && errno == EINVAL);
    assert(open_no_symlinks("", O_RDONLY) == -1 && errno == EINVAL);
    assert(fd_to_canonical_path(-1) == NULL && errno == EBADF);
    printf("[PASS] Invalid argument rejection\n");

    /* 2. Setup temporary test directory */
    char tmpl[] = "/tmp/test_path_safety_XXXXXX";
    char *test_dir = mkdtemp(tmpl);
    if (!test_dir) {
        char tmpl_alt[] = "./test_path_safety_XXXXXX";
        test_dir = mkdtemp(tmpl_alt);
    }
    assert(test_dir != NULL);

    char real_subdir[512];
    snprintf(real_subdir, sizeof(real_subdir), "%s/real_dir", test_dir);
    assert(mkdir(real_subdir, 0700) == 0);

    char real_file[512];
    snprintf(real_file, sizeof(real_file), "%s/real_dir/file.txt", test_dir);
    int fd_create = open(real_file, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert(fd_create >= 0);
    assert(write(fd_create, "hello", 5) == 5);
    close(fd_create);

    /* 3. Open real directory without symlinks */
    int fd = open_no_symlinks(real_subdir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    assert(fd >= 0);

    char *canon = fd_to_canonical_path(fd);
    assert(canon != NULL);
    assert(strstr(canon, "real_dir") != NULL);
    free(canon);
    close(fd);
    printf("[PASS] Open directory without symlinks and canonical path resolution\n");

    /* 4. Open real file without symlinks */
    fd = open_no_symlinks(real_file, O_RDONLY | O_CLOEXEC);
    assert(fd >= 0);
    canon = fd_to_canonical_path(fd);
    assert(canon != NULL);
    assert(strstr(canon, "file.txt") != NULL);
    free(canon);
    close(fd);
    printf("[PASS] Open regular file without symlinks\n");

    /* 5. Reject leaf symlink */
    char sym_leaf[512];
    snprintf(sym_leaf, sizeof(sym_leaf), "%s/sym_leaf", test_dir);
    assert(symlink(real_subdir, sym_leaf) == 0);

    fd = open_no_symlinks(sym_leaf, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    assert(fd == -1);
    assert(errno == ELOOP);
    printf("[PASS] Reject leaf symlink with ELOOP\n");

    /* 6. Reject parent symlink */
    char parent_sym_subdir[512];
    snprintf(parent_sym_subdir, sizeof(parent_sym_subdir), "%s/sym_leaf/file.txt", test_dir);

    fd = open_no_symlinks(parent_sym_subdir, O_RDONLY | O_CLOEXEC);
    assert(fd == -1);
    printf("[PASS] Reject parent directory symlink\n");

    /* Cleanup */
    unlink(sym_leaf);
    unlink(real_file);
    rmdir(real_subdir);
    rmdir(test_dir);

    printf("=== All Path Safety Tests Passed ===\n");
    return 0;
}
