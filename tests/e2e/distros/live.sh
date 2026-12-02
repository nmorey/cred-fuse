#!/bin/bash
# Live Host Distro Adapter for cred-fuse E2E test harness
# Zero-footprint: no packages installed/uninstalled, no users created/deleted, no TPM NVRAM mutated.

distro_detect() {
    [ "${DISTRO:-}" = "live" ]
}

distro_setup() {
    local src_dir="$1"
    echo "=== [Distro: live] Validating Safe Live Environment ==="

    # 1. Strictly forbid any fixture other than 'direct'
    IFS=',' read -ra FIXTURE_LIST <<< "${FIXTURES_ARG:-direct}"
    for f in "${FIXTURE_LIST[@]}"; do
        if [ "$f" != "direct" ]; then
            echo "Error: [Distro: live] Fixture '$f' is strictly prohibited on a live host." >&2
            echo "Only the 'direct' mount fixture is permitted in live mode to protect host systemd state." >&2
            return 1
        fi
    done

    # 2. Check required binaries in PATH
    local missing_bins=()
    for bin in mount.cred-fuse cred-encrypt cred-decrypt; do
        if ! command -v "$bin" >/dev/null 2>&1; then
            missing_bins+=("$bin")
        fi
    done
    if [ ${#missing_bins[@]} -gt 0 ]; then
        echo "Error: [Distro: live] Missing required binaries in PATH: ${missing_bins[*]}" >&2
        echo "Build the project first or use --bin-dir <path> to specify their location." >&2
        return 1
    fi

    # 3. Validate --daemon-user
    if [ -z "${TEST_DAEMON_USER:-}" ]; then
        echo "Error: [Distro: live] --daemon-user <user> is required in live mode." >&2
        return 1
    fi
    if ! id "$TEST_DAEMON_USER" >/dev/null 2>&1; then
        echo "Error: [Distro: live] Specified daemon user '$TEST_DAEMON_USER' does not exist." >&2
        return 1
    fi
    local daemon_uid
    daemon_uid=$(id -u "$TEST_DAEMON_USER")
    if [ "$daemon_uid" -ge 1000 ]; then
        echo "Error: [Distro: live] Daemon user '$TEST_DAEMON_USER' has UID $daemon_uid >= 1000. Must be a system account (UID < 1000)." >&2
        return 1
    fi

    # 4. Validate --regular-user
    if [ -z "${TEST_REGULAR_USER:-}" ]; then
        echo "Error: [Distro: live] --regular-user <user> is required in live mode." >&2
        return 1
    fi
    if ! id "$TEST_REGULAR_USER" >/dev/null 2>&1; then
        echo "Error: [Distro: live] Specified regular user '$TEST_REGULAR_USER' does not exist." >&2
        return 1
    fi
    local regular_uid
    regular_uid=$(id -u "$TEST_REGULAR_USER")
    if [ "$regular_uid" -lt 1000 ]; then
        echo "Error: [Distro: live] Regular user '$TEST_REGULAR_USER' has UID $regular_uid < 1000. Must be a regular account (UID >= 1000)." >&2
        return 1
    fi

    # 5. Validate --tpm-pubkey
    if [ -z "${PUBKEY_FILE:-}" ]; then
        echo "Error: [Distro: live] --tpm-pubkey <path> is required in live mode." >&2
        return 1
    fi
    if [ ! -f "$PUBKEY_FILE" ]; then
        echo "Error: [Distro: live] Public key file '$PUBKEY_FILE' not found." >&2
        return 1
    fi

    # 6. Validate --tpm-handle exists on TPM
    TPM_HANDLE="${TPM_HANDLE:-0x81010002}"
    if ! tpm2_getcap handles-persistent -T "device:${TPM_DEV}" 2>/dev/null | grep -qi "$TPM_HANDLE"; then
        echo "Error: [Distro: live] Specified TPM handle $TPM_HANDLE does not exist on $TPM_DEV." >&2
        return 1
    fi

    echo "Live environment verified:"
    echo "  Daemon user:  $TEST_DAEMON_USER (UID $daemon_uid)"
    echo "  Regular user: $TEST_REGULAR_USER (UID $regular_uid)"
    echo "  TPM Pubkey:   $PUBKEY_FILE"
    echo "  TPM Handle:   $TPM_HANDLE"
    return 0
}

distro_cleanup() {
    # Strictly a no-op: zero host modifications were made
    :
}
