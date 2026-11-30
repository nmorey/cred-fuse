#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <getopt.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>

#include <openssl/crypto.h>

#include "cred_opts.h"
#include "tpm.h"
#include "secure_mem.h"
#include "pubkey.h"
#include "envelope.h"

struct cred_fuse_opts global_opts = {0};
int mlockall_active = 0;

static void print_usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s -c <tpm_handle> -p <rel_path> -m <octal_mode> -k <tpm_pubkey> [-T <tcti>] [-i <in_file>] [-o <out_file>]\n"
            "\n"
            "Decrypts a CRED_ENV v3 hybrid envelope using a TPM 2.0 persistent ECC key.\n"
            "\n"
            "Required arguments:\n"
            "  -c, --handle <handle>   Persistent TPM 2.0 handle in hex (0x81000000 - 0x81FFFFFF)\n"
            "  -p, --path <rel_path>   Relative path in the mounted FUSE filesystem\n"
            "  -m, --mode <octal_mode> File permissions in octal (e.g. 0600, 0400, 0640)\n"
            "  -k, --pubkey <path>     Pinned TPM ECC public key file (PEM or TSS2 TPM2B_PUBLIC)\n"
            "\n"
            "Optional arguments:\n"
            "  -T, --tcti <tcti>       TCTI configuration string (default: device:/dev/tpmrm0)\n"
            "  -i, --input <path>      Input encrypted file (default: stdin)\n"
            "  -o, --output <path>     Output plaintext file (default: stdout)\n"
            "  -h, --help              Show this help message\n",
            prog);
}

static int read_all_stream(int fd, uint8_t **buf_out, size_t *len_out, size_t max_bytes) {
    uint8_t *buf = malloc(max_bytes + 1);
    if (!buf) {
        return -ENOMEM;
    }

    size_t total = 0;
    while (total < max_bytes + 1) {
        ssize_t r = read(fd, buf + total, (max_bytes + 1) - total);
        if (r < 0) {
            if (errno == EINTR) continue;
            int err = -errno;
            free(buf);
            return err;
        }
        if (r == 0) break;
        total += (size_t)r;
    }

    if (total > max_bytes) {
        free(buf);
        return -EFBIG;
    }

    *buf_out = buf;
    *len_out = total;
    return 0;
}

static int write_all_fd(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t written = 0;
    while (written < len) {
        ssize_t w = write(fd, p + written, len - written);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        written += (size_t)w;
    }
    return 0;
}

#if defined(CRED_FUSE_TESTING) || defined(CRED_FUSE_ENABLE_SWTPM)
#warning "Compiling INSECURE test build with privilege and TPM checks bypassed"
#endif

int main(int argc, char *argv[]) {
    prctl(PR_SET_DUMPABLE, 0);
    struct rlimit core_limit = {0, 0};
    setrlimit(RLIMIT_CORE, &core_limit);

    sanitize_process_env();

    if (mlockall(MCL_CURRENT | MCL_FUTURE) == 0) {
        mlockall_active = 1;
    }

    const char *handle_str = NULL;
    const char *rel_path = NULL;
    const char *mode_str = NULL;
    const char *pubkey_path = NULL;
    const char *tcti_str = NULL;
    const char *in_path = NULL;
    const char *out_path = NULL;

    static const struct option long_opts[] = {
        {"handle", required_argument, NULL, 'c'},
        {"path",   required_argument, NULL, 'p'},
        {"mode",   required_argument, NULL, 'm'},
        {"pubkey", required_argument, NULL, 'k'},
        {"tcti",   required_argument, NULL, 'T'},
        {"input",  required_argument, NULL, 'i'},
        {"output", required_argument, NULL, 'o'},
        {"help",   no_argument,       NULL, 'h'},
        {NULL, 0, NULL, 0}
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "c:p:m:k:T:i:o:h", long_opts, NULL)) != -1) {
        switch (opt) {
            case 'c': handle_str = optarg; break;
            case 'p': rel_path = optarg; break;
            case 'm': mode_str = optarg; break;
            case 'k': pubkey_path = optarg; break;
            case 'T': tcti_str = optarg; break;
            case 'i': in_path = optarg; break;
            case 'o': out_path = optarg; break;
            case 'h':
                print_usage(argv[0]);
                return 0;
            default:
                print_usage(argv[0]);
                return 1;
        }
    }

    if (!handle_str || !rel_path || !mode_str || !pubkey_path || optind < argc) {
        fprintf(stderr, "Error: --handle (-c), --path (-p), --mode (-m), and --pubkey (-k) are required.\n");
        print_usage(argv[0]);
        return 1;
    }

    char *endptr = NULL;
    errno = 0;
    unsigned long handle_val = strtoul(handle_str, &endptr, 16);
    if (errno != 0 || endptr == handle_str || *endptr != '\0' ||
        handle_val < 0x81000000UL || handle_val > 0x81FFFFFFUL) {
        fprintf(stderr, "Error: Invalid TPM handle '%s' (must be persistent handle in range 0x81000000 - 0x81FFFFFF).\n", handle_str);
        return 1;
    }
    global_opts.tpm_handle = (uint32_t)handle_val;

    mode_t mode = 0;
    if (parse_octal_mode(mode_str, &mode) < 0) {
        fprintf(stderr, "Error: Invalid octal mode '%s' (expected octal value between 0000 and 07777).\n", mode_str);
        return 1;
    }

    const char *clean_path = NULL;
    if (validate_relative_path(rel_path, &clean_path) < 0) {
        fprintf(stderr, "Error: Invalid relative path '%s' (must be non-empty and contain no '..' components).\n", rel_path);
        return 1;
    }

    if (tcti_str) {
        if (!validate_tcti(tcti_str)) {
            fprintf(stderr, "Error: Invalid or disallowed TCTI configuration '%s'.\n", tcti_str);
            return 1;
        }
        global_opts.tcti = (char *)tcti_str;
    } else {
        global_opts.tcti = "device:/dev/tpmrm0";
    }

    if (pubkey_path) {
        global_opts.tpm_pubkey = (char *)pubkey_path;
    }
    global_opts.max_file_size = MAX_ALLOWED_FILE_SIZE;

    if (tpm_init(global_opts.tcti, global_opts.tpm_handle, global_opts.tpm_pubkey) < 0) {
        fprintf(stderr, "Error: Failed to initialize TPM subsystem.\n");
        return 1;
    }

    if (tpm_check_health() < 0) {
        fprintf(stderr, "Error: TPM lockout check or public key verification failed.\n");
        return 1;
    }

    int ret = 1;
    int in_fd = STDIN_FILENO;
    int out_fd = STDOUT_FILENO;
    uint8_t *enc_buf = NULL;
    size_t enc_len = 0;
    struct decrypted_node out_node = {0};
    int created_out_file = 0;

    if (in_path) {
        in_fd = open(in_path, O_RDONLY | O_CLOEXEC);
        if (in_fd < 0) {
            fprintf(stderr, "Error: Cannot open input file '%s': %s\n", in_path, strerror(errno));
            goto cleanup;
        }
    }

    size_t max_enc_size = (size_t)MAX_ALLOWED_FILE_SIZE + sizeof(struct cred_env_hdr) +
                          (CRED_ENV_MAX_RECIPIENTS * sizeof(struct cred_env_v3_recipient));
    int read_res = read_all_stream(in_fd, &enc_buf, &enc_len, max_enc_size);
    if (read_res < 0) {
        if (read_res == -EFBIG) {
            fprintf(stderr, "Error: Encrypted input exceeds maximum envelope size (%zu bytes).\n", max_enc_size);
        } else {
            fprintf(stderr, "Error: Failed to read encrypted input: %s\n", strerror(-read_res));
        }
        goto cleanup;
    }

    uint64_t file_version = 0;
    if (decrypt_envelope_version(enc_buf, enc_len, rel_path, mode, &out_node, &file_version) < 0) {
        fprintf(stderr, "Error: Envelope decryption failed (authentication failure, corrupted envelope, or mismatched path/mode).\n");
        goto cleanup;
    }
    if (file_version < CRED_ENV_CUR_VERSION) {
        fprintf(stderr, "Notice: Decrypted legacy CRED_ENV v%llu envelope; please re-encrypt to v%llu using cred-encrypt.\n",
                (unsigned long long)file_version, (unsigned long long)CRED_ENV_CUR_VERSION);
    }

    if (out_path) {
        out_fd = open(out_path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (out_fd < 0) {
            if (errno == EEXIST) {
                fprintf(stderr, "Error: Output file '%s' already exists. Refusing to overwrite for security.\n", out_path);
            } else {
                fprintf(stderr, "Error: Cannot create output file '%s': %s\n", out_path, strerror(errno));
            }
            goto cleanup;
        }
        created_out_file = 1;
    }

    if (write_all_fd(out_fd, out_node.buf, out_node.len) < 0) {
        fprintf(stderr, "Error: Failed writing decrypted plaintext.\n");
        goto cleanup;
    }

    if (out_path) {
        if (fsync(out_fd) != 0) {
            fprintf(stderr, "Error: Failed to fsync '%s': %s\n", out_path, strerror(errno));
            goto cleanup;
        }
    }

    ret = 0;

cleanup:
    clean_decrypted_node(&out_node);
    tpm_cleanup();
    if (enc_buf) {
        OPENSSL_cleanse(enc_buf, enc_len);
        free(enc_buf);
    }
    if (in_path && in_fd >= 0) close(in_fd);
    if (out_path && out_fd >= 0) {
        close(out_fd);
        if (ret != 0 && created_out_file) {
            unlink(out_path);
        }
    }
    return ret;
}
