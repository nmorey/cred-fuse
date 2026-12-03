#define _GNU_SOURCE

#include "mount_identity.h"

#include <stdio.h>
#include <string.h>

int main(void) {
    struct mount_identity proc_id;
    struct mount_identity root_id;
    struct mount_identity invalid_id;
    struct mount_identity missing_id;

    printf("=== Running Mount Identity Tests ===\n");

    if (mount_identity_capture("/proc", &proc_id) != 0 || !proc_id.valid) {
        fprintf(stderr, "FAIL: could not capture identity of /proc\n");
        return 1;
    }
    printf("[PASS] capture /proc (%u:%u)\n", proc_id.major, proc_id.minor);

    if (!mount_identity_matches("/proc", &proc_id)) {
        fprintf(stderr, "FAIL: /proc no longer matches its captured identity\n");
        return 1;
    }
    printf("[PASS] /proc matches its captured identity\n");

    if (mount_identity_capture("/", &root_id) != 0 || !root_id.valid) {
        fprintf(stderr, "FAIL: could not capture identity of /\n");
        return 1;
    }

    if (proc_id.major != root_id.major || proc_id.minor != root_id.minor) {
        if (mount_identity_matches("/", &proc_id)) {
            fprintf(stderr, "FAIL: / matched the distinct /proc identity\n");
            return 1;
        }
        printf("[PASS] distinct mount does not match\n");
    } else {
        printf("[SKIP] /proc and / share the same device in this environment\n");
    }

    memset(&invalid_id, 0, sizeof(invalid_id));
    if (!mount_identity_matches("/proc", &invalid_id)) {
        fprintf(stderr, "FAIL: invalid identity should preserve legacy behaviour\n");
        return 1;
    }
    printf("[PASS] invalid identity falls back to legacy behaviour\n");

    if (mount_identity_capture("/tmp/cred-fuse-mount-identity-no-such-path",
                               &missing_id) == 0) {
        fprintf(stderr, "FAIL: captured identity for a non-mount path\n");
        return 1;
    }
    printf("[PASS] non-mount path is rejected\n");

    if (mount_identity_matches("/tmp/cred-fuse-mount-identity-no-such-path",
                               &proc_id)) {
        fprintf(stderr, "FAIL: non-mount path matched a captured identity\n");
        return 1;
    }
    printf("[PASS] non-mount path does not match\n");

    printf("=== All Mount Identity Tests Passed ===\n");
    return 0;
}
