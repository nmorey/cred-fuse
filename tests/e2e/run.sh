#!/bin/bash
set -euo pipefail

# cred-fuse End-to-End & Hardware Test Suite Orchestrator
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
export REPO_ROOT

# Parse arguments
DISTRO=""
FIXTURES_ARG="direct,systemd"
STRICT_FIXTURES=0
SKIP_PKG=0
NO_CLEANUP=0
TPM_DEV_ARG=""

print_usage() {
    cat << EOF
Usage: $0 [options]

Options:
  --distro <name>       Package distro adapter (default: auto-detect, e.g. rpm)
  --fixtures <list>     Comma-separated list of mount fixtures (default: direct,systemd)
  --tpm-dev <device>    In-kernel TPM device (default: auto-detect /dev/tpmrm*)
  --skip-pkg            Skip package build and installation step
  --no-cleanup          Do not remove test environment or package upon exit
  -h, --help            Show this help message
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --distro)
            DISTRO="$2"
            shift 2
            ;;
        --fixtures)
            FIXTURES_ARG="$2"
            STRICT_FIXTURES=1
            shift 2
            ;;
        --tpm-dev)
            TPM_DEV_ARG="$2"
            shift 2
            ;;
        --skip-pkg)
            SKIP_PKG=1
            shift
            ;;
        --no-cleanup)
            NO_CLEANUP=1
            shift
            ;;
        -h|--help)
            print_usage
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            print_usage
            exit 1
            ;;
    esac
done

# Root requirement check
if [ "$(id -u)" -ne 0 ]; then
    echo "Error: $0 must be run as root." >&2
    exit 1
fi

# Cleanup stack (LIFO)
declare -a CLEANUP_HOOKS=()

register_cleanup() {
    CLEANUP_HOOKS=("$*" "${CLEANUP_HOOKS[@]}")
}

run_cleanup() {
    if [ "$NO_CLEANUP" -eq 1 ]; then
        echo "=== [Cleanup] Skipped (--no-cleanup set) ==="
        return
    fi
    echo "=== [Cleanup] Running registered teardown hooks ==="
    for hook in "${CLEANUP_HOOKS[@]}"; do
        eval "$hook" 2>/dev/null || true
    done
}
trap run_cleanup EXIT INT TERM

# -------------------------------------------------------------
# Phase 1: Distro Packaging & Installation
# -------------------------------------------------------------
if [ -z "$DISTRO" ]; then
    for candidate in "${SCRIPT_DIR}/distros"/*.sh; do
        if [ -f "$candidate" ]; then
            source "$candidate"
            if distro_detect; then
                DISTRO="$(basename "$candidate" .sh)"
                break
            fi
        fi
    done
fi

if [ -z "$DISTRO" ]; then
    echo "Error: Could not auto-detect Linux distribution. Specify with --distro <name>." >&2
    exit 1
fi

DISTRO_FILE="${SCRIPT_DIR}/distros/${DISTRO}.sh"
if [ ! -f "$DISTRO_FILE" ]; then
    echo "Error: Distro adapter not found: $DISTRO_FILE" >&2
    exit 1
fi
source "$DISTRO_FILE"

if [ "$SKIP_PKG" -eq 0 ]; then
    distro_pkg_install "$REPO_ROOT"
    register_cleanup "distro_pkg_uninstall"
else
    echo "=== Skipping package build & installation (--skip-pkg) ==="
fi

# -------------------------------------------------------------
# Phase 2: Environment Setup
# -------------------------------------------------------------
echo "=== Setting up hardware test environment ==="

# 1. Discover TPM device
TPM_DEV="$TPM_DEV_ARG"
if [ -z "$TPM_DEV" ]; then
    for dev in /dev/tpmrm[0-9]*; do
        if [ -c "$dev" ]; then
            TPM_DEV="$dev"
            break
        fi
    done
fi

if [ -z "$TPM_DEV" ] || [ ! -c "$TPM_DEV" ]; then
    echo "Error: In-kernel TPM device (/dev/tpmrm*) not found or inaccessible." >&2
    exit 1
fi
echo "Using TPM device: $TPM_DEV"

if [ ! -c /dev/fuse ]; then
    echo "Error: /dev/fuse character device not found." >&2
    exit 1
fi

# Ensure permissions across namespaces
chown root:tss "$TPM_DEV" /dev/fuse 2>/dev/null || true
chmod 0666 "$TPM_DEV" /dev/fuse 2>/dev/null || true

# 2. Provision Test Users
TEST_DAEMON_USER="testdaemon"
TEST_REGULAR_USER="testuser"

if ! id "$TEST_DAEMON_USER" >/dev/null 2>&1; then
    useradd -r -s /bin/sh "$TEST_DAEMON_USER"
    register_cleanup "userdel -f $TEST_DAEMON_USER"
fi

if ! id "$TEST_REGULAR_USER" >/dev/null 2>&1; then
    useradd -u 1500 -s /bin/sh "$TEST_REGULAR_USER"
    register_cleanup "userdel -f $TEST_REGULAR_USER"
fi

# 3. Create test work directories
TEST_BASE_DIR=$(mktemp -d -t cred-fuse-e2e-XXXXXX)
chmod 0755 "$TEST_BASE_DIR"
register_cleanup "rm -rf $TEST_BASE_DIR"

SOURCE_DIR="${TEST_BASE_DIR}/source"
MOUNT_DIR="${TEST_BASE_DIR}/credentials"
PUBKEY_FILE="${TEST_BASE_DIR}/tpm_pub.pem"

mkdir -p "$SOURCE_DIR" "$MOUNT_DIR"
chown root:root "$TEST_BASE_DIR" "$SOURCE_DIR" "$MOUNT_DIR"
chmod 0755 "$TEST_BASE_DIR" "$SOURCE_DIR" "$MOUNT_DIR"

# 4. Provision persistent TPM primary key
echo "Provisioning persistent TPM key via cred-decrypt --setup..."
tpm2_startup -c -T "device:${TPM_DEV}" 2>/dev/null || true
cred-decrypt --setup -c 0x81010002 -T "device:${TPM_DEV}" -o "$PUBKEY_FILE"
chown root:root "$PUBKEY_FILE"
chmod 0644 "$PUBKEY_FILE"
register_cleanup "tpm2_evictcontrol -C o -c 0x81010002 -T 'device:${TPM_DEV}' 2>/dev/null || true"

export SOURCE_DIR MOUNT_DIR PUBKEY_FILE TPM_DEV TEST_DAEMON_USER TEST_REGULAR_USER

# -------------------------------------------------------------
# Phase 3: Execute Test Cases Across Requested Fixtures
# -------------------------------------------------------------
IFS=',' read -ra FIXTURES <<< "$FIXTURES_ARG"

for fixture_name in "${FIXTURES[@]}"; do
    FIXTURE_FILE="${SCRIPT_DIR}/fixtures/${fixture_name}.sh"
    if [ ! -f "$FIXTURE_FILE" ]; then
        echo "Error: Unknown mount fixture '${fixture_name}' (${FIXTURE_FILE} not found)" >&2
        exit 1
    fi

    # Subshell execution keeps fixture variables isolated
    (
        source "$FIXTURE_FILE"

        if ! fixture_is_supported; then
            if [ "$STRICT_FIXTURES" -eq 1 ]; then
                echo "Error: Required fixture '${fixture_name}' is not supported in this environment!" >&2
                exit 1
            else
                echo "Warning: Fixture '${fixture_name}' is not supported; skipping."
                exit 0
            fi
        fi

        echo "=========================================================="
        echo "=== Running E2E Suite with Fixture: ${fixture_name} ==="
        echo "=========================================================="

        # Mount
        fixture_mount "$SOURCE_DIR" "$MOUNT_DIR" "$PUBKEY_FILE" "$TPM_DEV"

        # Execute test cases
        for test_case in "${SCRIPT_DIR}/cases"/*.sh; do
            if [ -x "$test_case" ]; then
                echo "Running test: $(basename "$test_case")..."
                bash "$test_case"
            fi
        done

        # Unmount
        fixture_umount "$MOUNT_DIR"
        echo "=== Fixture '${fixture_name}' tests PASSED ==="
    )
done

echo "=========================================================="
echo "=== ALL E2E & HARDWARE INTEGRATION TESTS PASSED ==="
echo "=========================================================="
