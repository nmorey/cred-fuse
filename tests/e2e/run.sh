#!/bin/bash
set -euo pipefail

# cred-fuse End-to-End & Hardware Test Suite Orchestrator
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
export REPO_ROOT

# Defaults
DISTRO="live"
FIXTURES_ARG=""
STRICT_FIXTURES=0
NO_CLEANUP=0
BIN_DIR=""
TPM_DEV_ARG=""
TPM_HANDLE="0x81010002"
TEST_DAEMON_USER=""
TEST_REGULAR_USER=""
PUBKEY_FILE=""

print_usage() {
    cat << EOF
Usage: $0 [options]

By default, $0 runs in safe 'live' mode: no packages installed/uninstalled,
no users created/deleted, no TPM NVRAM mutated.

Options:
  --distro <name>         Distro adapter: 'live' (default) or 'rpm'
  --fixtures <list>       Comma-separated mount fixtures (default: direct for live, direct,systemd for rpm)
  --bin-dir <path>        Directory containing binaries to prepend to PATH
  --daemon-user <user>    Existing system daemon user with UID < 1000 (required for live)
  --regular-user <user>   Existing regular user with UID >= 1000 (required for live)
  --tpm-pubkey <path>     Path to exported TPM public key PEM file (required for live)
  --tpm-handle <hex>      Persistent TPM handle in NVRAM (default: 0x81010002)
  --tpm-dev <device>      In-kernel TPM device (default: auto-detect /dev/tpmrm*)
  --no-cleanup            Do not remove test work directories upon exit
  -h, --help              Show this help message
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
        --bin-dir)
            BIN_DIR="$2"
            shift 2
            ;;
        --daemon-user)
            TEST_DAEMON_USER="$2"
            shift 2
            ;;
        --regular-user)
            TEST_REGULAR_USER="$2"
            shift 2
            ;;
        --tpm-pubkey)
            PUBKEY_FILE="$2"
            shift 2
            ;;
        --tpm-handle)
            TPM_HANDLE="$2"
            shift 2
            ;;
        --tpm-dev)
            TPM_DEV_ARG="$2"
            shift 2
            ;;
        --no-cleanup)
            NO_CLEANUP=1
            shift
            ;;\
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

# Prepend binary directory to PATH if specified
if [ -n "$BIN_DIR" ]; then
    if [ ! -d "$BIN_DIR" ]; then
        echo "Error: Specified --bin-dir '$BIN_DIR' does not exist." >&2
        exit 1
    fi
    export PATH="$(cd "$BIN_DIR" && pwd):${PATH}"
fi

# Default fixtures based on distro
if [ -z "$FIXTURES_ARG" ]; then
    if [ "$DISTRO" = "live" ]; then
        FIXTURES_ARG="direct"
    else
        FIXTURES_ARG="direct,systemd"
    fi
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

# Discover TPM device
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

# Ensure device node permissions
chown root:tss "$TPM_DEV" /dev/fuse 2>/dev/null || true
chmod 0666 "$TPM_DEV" /dev/fuse 2>/dev/null || true

# Create test scratch directories
TEST_BASE_DIR=$(mktemp -d -t cred-fuse-e2e-XXXXXX)
chmod 0755 "$TEST_BASE_DIR"
register_cleanup "rm -rf $TEST_BASE_DIR"

SOURCE_DIR="${TEST_BASE_DIR}/source"
MOUNT_DIR="${TEST_BASE_DIR}/credentials"
mkdir -p "$SOURCE_DIR" "$MOUNT_DIR"
chown root:root "$TEST_BASE_DIR" "$SOURCE_DIR" "$MOUNT_DIR"
chmod 0755 "$TEST_BASE_DIR" "$SOURCE_DIR" "$MOUNT_DIR"

# Load Distro Adapter
DISTRO_FILE="${SCRIPT_DIR}/distros/${DISTRO}.sh"
if [ ! -f "$DISTRO_FILE" ]; then
    echo "Error: Distro adapter not found: $DISTRO_FILE" >&2
    exit 1
fi
source "$DISTRO_FILE"

# CI reporting helpers (GitHub Actions)
ci_group_start() {
    if [ -n "${GITHUB_ACTIONS:-}" ]; then
        echo "::group::$1"
    fi
}

ci_group_end() {
    if [ -n "${GITHUB_ACTIONS:-}" ]; then
        echo "::endgroup::"
    fi
}

ci_error() {
    if [ -n "${GITHUB_ACTIONS:-}" ]; then
        echo "::error file=$1,title=$2::$3"
    fi
}

ci_summary_init() {
    if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
        {
            echo "### E2E & Hardware Integration Test Results"
            echo ""
            echo "| Fixture | Test Case | Status | Duration |"
            echo "| :--- | :--- | :---: | :---: |"
        } >> "$GITHUB_STEP_SUMMARY"
    fi
}

ci_summary_row() {
    if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
        echo "| \`$1\` | \`$2\` | $3 | $4s |" >> "$GITHUB_STEP_SUMMARY"
    fi
}

# Execute distro setup
register_cleanup "distro_cleanup"
distro_setup "$REPO_ROOT"

# Export variables for test cases
export SOURCE_DIR MOUNT_DIR PUBKEY_FILE TPM_DEV TPM_HANDLE TEST_DAEMON_USER TEST_REGULAR_USER REPO_ROOT

# Initialize CI summary
ci_summary_init

# Execute test cases across requested fixtures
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
                ci_error "$FIXTURE_FILE" "Fixture Unsupported" "Required fixture '${fixture_name}' is not supported in this environment!"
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
        fixture_mount "$SOURCE_DIR" "$MOUNT_DIR" "$PUBKEY_FILE" "$TPM_DEV" "$TPM_HANDLE"

        # Execute test cases
        for test_case in "${SCRIPT_DIR}/cases"/*.sh; do
            if [ -x "$test_case" ]; then
                case_name=$(basename "$test_case")
                ci_group_start "[Fixture: ${fixture_name}] ${case_name}"
                echo "Running test: ${case_name}..."

                start_time=$(date +%s%N 2>/dev/null || date +%s)
                case_status=0

                bash "$test_case" || case_status=$?

                end_time=$(date +%s%N 2>/dev/null || date +%s)
                duration="0.0"
                if [ ${#start_time} -gt 10 ]; then
                    duration=$(awk -v s="$start_time" -v e="$end_time" 'BEGIN { printf "%.2f", (e - s) / 1000000000 }')
                else
                    duration=$((end_time - start_time))
                fi

                if [ "$case_status" -eq 0 ]; then
                    ci_summary_row "$fixture_name" "$case_name" "🟢 PASS" "$duration"
                    ci_group_end
                else
                    ci_error "$test_case" "E2E Test Failed (${fixture_name} - ${case_name})" "Test case ${case_name} failed under fixture '${fixture_name}'"
                    ci_summary_row "$fixture_name" "$case_name" "🔴 FAIL" "$duration"
                    ci_group_end
                    exit 1
                fi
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
