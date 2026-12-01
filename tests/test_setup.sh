#!/bin/bash
set -e
BINARY_DIR="$1"

if [ -z "$BINARY_DIR" ]; then
    echo "Error: BINARY_DIR not specified to test_setup.sh" >&2
    exit 1
fi

WORKDIR=$(mktemp -d -t cred-fuse-test-XXXXXX)
echo "Working directory: $WORKDIR"

# Save the workdir immediately for cleanup if setup fails
echo "$WORKDIR" > "${BINARY_DIR}/test_workdir.txt"

cleanup_failure() {
    echo "Setup failed! Performing cleanup..."
    if [ -f "${BINARY_DIR}/swtpm.pid" ]; then
        kill $(cat "${BINARY_DIR}/swtpm.pid") 2>/dev/null || true
    fi
    rm -rf "$WORKDIR"
    rm -f "${BINARY_DIR}/test_workdir.txt" "${BINARY_DIR}/swtpm.pid"
}
trap cleanup_failure ERR

export DBUS_SESSION_BUS_ADDRESS=/dev/null
export TSS2_LOG=all+none
TCTI_ARG="swtpm:path=${WORKDIR}/swtpm.sock"

if ! command -v swtpm >/dev/null 2>&1; then
    echo "Error: swtpm is required to run tests safely. Aborting to protect real TPM." >&2
    exit 1
fi

# 1. Setup swtpm (UNIX domain socket)
mkdir -p "${WORKDIR}/tpmstate"
swtpm socket --tpmstate dir="${WORKDIR}/tpmstate" --tpm2 \
    --ctrl type=unixio,path="${WORKDIR}/swtpm.sock.ctrl" \
    --server type=unixio,path="${WORKDIR}/swtpm.sock" \
    --flags not-need-init,startup-clear >/dev/null 2>&1 &
SWTPM_PID=$!
echo "$SWTPM_PID" > "${BINARY_DIR}/swtpm.pid"
sleep 1

if [[ "$TCTI_ARG" != swtpm:path=* ]] || [ ! -S "${WORKDIR}/swtpm.sock" ]; then
    echo "Error: swtpm socket was not created at ${WORKDIR}/swtpm.sock. Aborting to protect real TPM." >&2
    exit 1
fi

# 2. Key Generation
tpm2_startup -c -T "$TCTI_ARG"
tpm2_createprimary -Q -C o -G ecc256 -a 'decrypt|fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda' -c "${WORKDIR}/primary.ctx" -T "$TCTI_ARG"
tpm2_evictcontrol -C o -c "${WORKDIR}/primary.ctx" 0x81010002 -T "$TCTI_ARG" || true
tpm2_flushcontext -t -T "$TCTI_ARG" || true
rm -f "${WORKDIR}/primary.ctx"
tpm2_readpublic -Q -c 0x81010002 -f pem -o "${WORKDIR}/tpm_pub.pem" -T "$TCTI_ARG"
chmod 644 "${WORKDIR}/tpm_pub.pem"

mkdir -p "${WORKDIR}/source" "${WORKDIR}/credentials"

echo "Setup completed successfully."
