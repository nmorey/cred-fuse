#define _DEFAULT_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <endian.h>

#include "envelope.h"
#include "cred_opts.h"

struct cred_fuse_opts global_opts = {0};
int mlockall_active = 0;

struct header_generation_test_case {
    const char *name;
    uint64_t version;
    uint16_t num_recipients;
    off_t payload_len;
    int expected_mount_supported;   /* 1 if mount.cred-fuse accepts it (current format only) */
    int expected_version_supported; /* 1 if supported across known versions (min_version=0) */
};

static const struct header_generation_test_case GENERATION_TESTS[] = {
    /* Legacy v1 and v2: dropped, unsupported */
    {
        .name = "Legacy Generation 1 (dropped)",
        .version = CRED_ENV_VERSION_1,
        .num_recipients = 1,
        .payload_len = 64,
        .expected_mount_supported = 0,
        .expected_version_supported = 0,
    },
    {
        .name = "Legacy Generation 2 (dropped)",
        .version = CRED_ENV_VERSION_2,
        .num_recipients = 1,
        .payload_len = 42,
        .expected_mount_supported = 0,
        .expected_version_supported = 0,
    },

    /* Generation 3: Current CRED_ENV v3 (Multi-tenant ECC NIST P-256) */
    {
        .name = "Generation 3 (v3, 1 Recipient, 42-byte payload)",
        .version = CRED_ENV_VERSION_3,
        .num_recipients = 1,
        .payload_len = 42,
        .expected_mount_supported = 1,
        .expected_version_supported = 1,
    },
    {
        .name = "Generation 3 (v3, 3 Recipients, 256-byte payload)",
        .version = CRED_ENV_VERSION_3,
        .num_recipients = 3,
        .payload_len = 256,
        .expected_mount_supported = 1,
        .expected_version_supported = 1,
    },
    {
        .name = "Generation 3 (v3, 5 Recipients, 65536-byte payload [max limit])",
        .version = CRED_ENV_VERSION_3,
        .num_recipients = 5,
        .payload_len = 65536,
        .expected_mount_supported = 1,
        .expected_version_supported = 1,
    },

    /* Generation 4: Future unreleased format */
    {
        .name = "Generation 4 (v4, future unreleased format)",
        .version = 4,
        .num_recipients = 1,
        .payload_len = 100,
        .expected_mount_supported = 0,
        .expected_version_supported = 0,
    },
    {
        .name = "Generation 999 (wildly invalid future version)",
        .version = 999,
        .num_recipients = 1,
        .payload_len = 100,
        .expected_mount_supported = 0,
        .expected_version_supported = 0,
    },
};

static const size_t NUM_GENERATION_TESTS = sizeof(GENERATION_TESTS) / sizeof(GENERATION_TESTS[0]);

static inline off_t get_overhead(uint64_t version, uint16_t num_recipients) {
    if (version == CRED_ENV_VERSION_3) {
        return (off_t)(CRED_ENV_V3_FIXED_HDR_SIZE + 
                       ((size_t)num_recipients * sizeof(struct cred_env_v3_recipient)));
    }
    return (off_t)50;
}

static void init_mock_hdr(struct cred_env_hdr *hdr, const char *magic, uint64_t version, uint16_t num_recipients, uint32_t payload_len) {
    memset(hdr, 0, sizeof(*hdr));
    memcpy(hdr->common.magic, magic, CRED_ENV_MAGIC_LEN);
    hdr->common.version = htobe64(version);
    if (version == CRED_ENV_VERSION_3) {
        hdr->v3.recipient_count = htobe16(num_recipients);
        hdr->v3.ciphertext_len = htobe32(payload_len);
    }
}

/* Test 1: All generations via strict mount and version-range interfaces */
static void test_all_generations(void) {
    printf("[1] Testing All Envelope Generations (v1, v2, v3, future)...\n");

    for (size_t i = 0; i < NUM_GENERATION_TESTS; i++) {
        const struct header_generation_test_case *tc = &GENERATION_TESTS[i];
        struct cred_env_hdr hdr;
        init_mock_hdr(&hdr, CRED_ENV_MAGIC, tc->version, tc->num_recipients, (uint32_t)tc->payload_len);

        off_t overhead = get_overhead(tc->version, tc->num_recipients);
        off_t raw_file_size = overhead + tc->payload_len;

        /* (A) Strict mount inspection (CRED_ENV_CUR_VERSION only) */
        ssize_t mount_res = envelope_inspect_header(&hdr, sizeof(hdr), raw_file_size, 65536);
        if (tc->expected_mount_supported) {
            assert(mount_res == tc->payload_len);
        } else {
            assert(mount_res == -EPROTONOSUPPORT);
        }

        /* (B) Version-aware inspection (min_version=0: all supported versions) */
        struct env_data ed = {0};
        ssize_t ver_res = envelope_inspect_header_version(&hdr, sizeof(hdr), raw_file_size, 65536, 0, &ed);
        if (tc->expected_version_supported) {
            assert(ver_res == tc->payload_len);
            assert(ed.version == tc->version);
            assert(ed.plaintext_len == (size_t)tc->payload_len);
        } else {
            assert(ver_res == -EPROTONOSUPPORT);
        }

        printf("  [PASS] %s\n", tc->name);
    }
}

/* Test 2: In-memory pointer extraction for full envelopes */
static void test_full_envelope_pointer_extraction(void) {
    printf("[2] Testing Typed Pointer Extraction for Full Envelopes...\n");

    /* v3 full envelope extraction */
    uint8_t buffer[2048];
    memset(buffer, 0xAA, sizeof(buffer));

    struct cred_env_hdr *hdr = (struct cred_env_hdr *)buffer;
    init_mock_hdr(hdr, CRED_ENV_MAGIC, CRED_ENV_VERSION_3, 2, 100);

    /* Fill marker bytes */
    hdr->v3.iv[0]  = 0x11;
    hdr->v3.tag[0] = 0x22;

    struct cred_env_v3_recipient *recips = 
        (struct cred_env_v3_recipient *)(buffer + CRED_ENV_V3_FIXED_HDR_SIZE);
    recips[0].key_id[0] = 0x33;
    recips[0].ephemeral_pubkey[0] = 0x44;
    recips[0].wrapped_secret[0] = 0x45;
    recips[1].key_id[0] = 0x55;
    recips[1].ephemeral_pubkey[0] = 0x66;
    recips[1].wrapped_secret[0] = 0x67;

    size_t overhead = CRED_ENV_V3_FIXED_HDR_SIZE + 2 * sizeof(struct cred_env_v3_recipient);
    buffer[overhead] = 0x77; /* first ciphertext byte */

    struct env_data ed = {0};
    ssize_t res = inspect_envelope_v3(hdr, sizeof(buffer), overhead + 100, 65536, &ed);
    assert(res == 100);
    assert(ed.version == CRED_ENV_VERSION_3);
    assert(ed.v3.recipient_count == 2);
    assert(ed.v3.iv != NULL && ed.v3.iv[0] == 0x11);
    assert(ed.v3.tag != NULL && ed.v3.tag[0] == 0x22);
    assert(ed.v3.recipients != NULL && ed.v3.recipients[0].key_id[0] == 0x33);
    assert(ed.v3.recipients[1].key_id[0] == 0x55);
    assert(ed.v3.ciphertext != NULL && ed.v3.ciphertext[0] == 0x77);

    printf("  [PASS] v3 envelope fields and multi-recipient pointers correctly resolved\n");
}

/* Test 3: Boundary conditions and corruptions */
static void test_generation_corruptions(void) {
    printf("[3] Testing Header Corruptions and Boundary Conditions Across Generations...\n");

    /* Test corruptions for v3 */
    struct cred_env_hdr hdr;

    /* 1. Invalid Magic */
    init_mock_hdr(&hdr, "NOT_CRED", CRED_ENV_VERSION_3, 1, 50);
    ssize_t res = envelope_inspect_header_version(&hdr, sizeof(hdr), 500, 65536, 0, NULL);
    assert(res == -EBADMSG);

    /* 2. Truncated header buffer (< sizeof(cred_env_commonhdr)) */
    init_mock_hdr(&hdr, CRED_ENV_MAGIC, CRED_ENV_VERSION_3, 1, 50);
    res = envelope_inspect_header_version(&hdr, sizeof(struct cred_env_commonhdr) - 1, 500, 65536, 0, NULL);
    assert(res == -EINVAL);

    /* 3. Invalid recipient count (0 or > 256) */
    init_mock_hdr(&hdr, CRED_ENV_MAGIC, CRED_ENV_VERSION_3, 0, 50);
    res = envelope_inspect_header_version(&hdr, sizeof(hdr), 500, 65536, 0, NULL);
    assert(res == -EBADMSG);

    init_mock_hdr(&hdr, CRED_ENV_MAGIC, CRED_ENV_VERSION_3, 300, 50);
    res = envelope_inspect_header_version(&hdr, sizeof(hdr), 500, 65536, 0, NULL);
    assert(res == -EBADMSG);

    /* 4. Zero payload boundary (raw_size == overhead) */
    init_mock_hdr(&hdr, CRED_ENV_MAGIC, CRED_ENV_VERSION_3, 1, 50);
    off_t overhead = get_overhead(CRED_ENV_VERSION_3, 1);
    res = envelope_inspect_header_version(&hdr, sizeof(hdr), overhead, 65536, 0, NULL);
    assert(res == -EBADMSG);

    /* 5. Undersized file (raw_size < overhead) */
    res = envelope_inspect_header_version(&hdr, sizeof(hdr), overhead - 1, 65536, 0, NULL);
    assert(res == -EBADMSG);

    /* 6. Oversized payload (raw_size - overhead > max_size) */
    init_mock_hdr(&hdr, CRED_ENV_MAGIC, CRED_ENV_VERSION_3, 1, 70000);
    res = envelope_inspect_header_version(&hdr, sizeof(hdr), overhead + 70000, 65536, 0, NULL);
    assert(res == -EFBIG);

    printf("  [PASS] Corruptions correctly rejected for Version 3\n");
}

/* Test 4: File Descriptor Inspection via envelope_inspect_file and envelope_inspect_file_version */
static void test_file_descriptor_inspection(void) {
    printf("[4] Testing File Descriptor Inspection Across Generations...\n");

    char tmp_path[] = "/tmp/test_cred_env_fd_XXXXXX";
    int fd = mkstemp(tmp_path);
    assert(fd >= 0);
    unlink(tmp_path);

    /* Short file (< sizeof(struct cred_env_commonhdr) bytes) */
    assert(write(fd, "SHORT_DATA", 10) == 10);
    ssize_t res = envelope_inspect_file(fd, 10, 65536);
    assert(res == -EINVAL);

    /* Test Current v3 file via file descriptor */
    lseek(fd, 0, SEEK_SET);
    struct cred_env_hdr hdr_v3;
    init_mock_hdr(&hdr_v3, CRED_ENV_MAGIC, CRED_ENV_VERSION_3, 2, 77);
    assert(write(fd, &hdr_v3, CRED_ENV_V3_FIXED_HDR_SIZE) == (ssize_t)CRED_ENV_V3_FIXED_HDR_SIZE);

    off_t raw_v3_size = get_overhead(CRED_ENV_VERSION_3, 2) + 77;
    res = envelope_inspect_file(fd, raw_v3_size, 65536);
    assert(res == 77);

    struct env_data ed = {0};
    res = envelope_inspect_file_version(fd, raw_v3_size, 65536, 0, &ed);
    assert(res == 77);
    assert(ed.version == CRED_ENV_VERSION_3);
    assert(ed.plaintext_len == 77);
    assert(ed.v3.recipient_count == 2);
    assert(ed.v3.ciphertext_len == 77);
    assert(ed.v3.recipients == NULL);
    assert(ed.v3.ciphertext == NULL);
    assert(ed.v3.iv == NULL);
    assert(ed.v3.tag == NULL);
    printf("  [PASS] Current v3 file descriptor inspection accepted by mount and CLI\n");

    close(fd);
}

int main(void) {
    printf("Starting Envelope Header Generation and Inspection Test Suite...\n");
    test_all_generations();
    test_full_envelope_pointer_extraction();
    test_generation_corruptions();
    test_file_descriptor_inspection();
    printf("All envelope generation inspection tests PASSED successfully!\n");
    return 0;
}
