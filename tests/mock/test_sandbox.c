#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <errno.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/ptrace.h>

#include "sandbox.h"

int main(void) {
    printf("=== Running Worker Sandbox Seccomp Filter Unit Tests ===\n");

    /* 1. Apply seccomp denylist filter and memory protections */
    int r = sandbox_worker_apply();
    assert(r == 0);
    printf("[PASS] sandbox_worker_apply initialization\n");

    /* 2. Verify open_by_handle_at is blocked and returns EPERM */
    int fd = syscall(SYS_open_by_handle_at, -1, NULL, 0);
    assert(fd == -1);
    assert(errno == EPERM);
    printf("[PASS] open_by_handle_at blocked with EPERM\n");

    /* 3. Verify name_to_handle_at is blocked and returns EPERM */
    int ret = syscall(SYS_name_to_handle_at, -1, "", NULL, NULL, 0);
    assert(ret == -1);
    assert(errno == EPERM);
    printf("[PASS] name_to_handle_at blocked with EPERM\n");

    /* 4. Verify ptrace is blocked and returns EPERM */
    long pret = ptrace(PTRACE_TRACEME, 0, NULL, NULL);
    assert(pret == -1);
    assert(errno == EPERM);
    printf("[PASS] ptrace blocked with EPERM\n");

    /* 5. Verify standard syscalls continue to function */
    pid_t pid = getpid();
    assert(pid > 0);

    int pipefds[2];
    assert(pipe(pipefds) == 0);
    assert(write(pipefds[1], "test", 4) == 4);
    char buf[8] = {0};
    assert(read(pipefds[0], buf, 4) == 4);
    assert(memcmp(buf, "test", 4) == 0);
    close(pipefds[0]);
    close(pipefds[1]);
    printf("[PASS] Standard syscalls operational\n");

    printf("=== All Sandbox Module Unit Tests Passed ===\n");
    return 0;
}
