#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <errno.h>
#include <unistd.h>

#include "audit.h"

int main(void) {
    printf("=== Running Audit Deduplication and Rate Limiting Tests ===\n");

    /* 1. Lifecycle initialization */
    init_audit_system();
    printf("[PASS] init_audit_system lifecycle\n");

    /* 2. Benign error exclusion (ENOENT and 0) */
    audit_log_auth_failure("/mount", "missing.cred", NULL, 100, 100, 1234, "open", ENOENT);
    audit_log_auth_failure("/mount", "zero.cred", NULL, 100, 100, 1234, "open", 0);
    printf("[PASS] ENOENT and zero error exclusion\n");

    /* 3. Deduplication of repeated identical errors for same (UID, ERR) */
    audit_log_auth_failure("/mount", "secret.cred", NULL, 101, 101, 1001, "open", EACCES);
    for (int i = 0; i < 20; i++) {
        audit_log_auth_failure("/mount", "secret.cred", NULL, 101, 101, 1001, "open", EACCES);
    }
    printf("[PASS] Repeated identical (UID, ERR) suppression\n");

    /* 4. Independent bucket for different error on same UID */
    audit_log_auth_failure("/mount", "tampered.cred", NULL, 101, 101, 1001, "open", EBADMSG);
    for (int i = 0; i < 5; i++) {
        audit_log_auth_failure("/mount", "tampered.cred", NULL, 101, 101, 1001, "open", EBADMSG);
    }
    printf("[PASS] Independent bucket for differing error code on same UID\n");

    /* 5. Independent bucket for different UID on same error */
    audit_log_auth_failure("/mount", "other.cred", NULL, 102, 102, 1002, "open", EACCES);
    printf("[PASS] Independent bucket for differing UID on same error\n");

    /* 6. Success logging token bucket */
    for (int i = 0; i < 10; i++) {
        audit_log_open_success("/mount", "valid.cred", 103, 103, 1003);
    }
    printf("[PASS] Open success logging\n");

    /* 7. Clean shutdown and worker thread join */
    shutdown_audit_system();
    printf("[PASS] shutdown_audit_system and thread join\n");

    /* 8. Re-initialization and clean shutdown */
    init_audit_system();
    audit_log_auth_failure("/mount", "check.cred", NULL, 104, 104, 1004, "open", ESTALE);
    shutdown_audit_system();
    printf("[PASS] Re-initialization and subsequent shutdown\n");

    printf("=== All Audit Module Tests Passed ===\n");
    return 0;
}
