#ifndef CRED_FUSE_OPTS_H
#define CRED_FUSE_OPTS_H

#if defined(CRED_FUSE_ENABLE_SWTPM) && !defined(CRED_FUSE_INSECURE_TEST_BUILD)
#error "CRED_FUSE_ENABLE_SWTPM can only be enabled if CRED_FUSE_INSECURE_TEST_BUILD is set"
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <openssl/crypto.h>

#define MAX_ALLOWED_FILE_SIZE 65536

extern char **environ;

static inline void sanitize_process_env(void) {
    if (environ) {
        for (char **ep = environ; *ep != NULL; ep++) {
            OPENSSL_cleanse(*ep, strlen(*ep));
        }
    }
    clearenv();
}

struct cred_fuse_opts {
    char *source_dir;
    size_t source_dir_len;
    int source_dir_fd;
    char *mountpoint;
    char *tpm_handle_str;
    uint32_t tpm_handle;
    char *tpm_pubkey;
    char *tcti;
    int max_open_files;
    int max_file_size;
    int max_threads;
};

extern struct cred_fuse_opts global_opts;

#endif /* CRED_FUSE_OPTS_H */
