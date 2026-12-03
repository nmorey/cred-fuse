#!/bin/bash
set -euo pipefail

echo "  -> [Case 11] CLI stream pipelines (stdin / stdout)"

# 1. Pipeline round-trip through cred-encrypt and cred-decrypt
SECRET_DATA="e2e-pipeline-secret-$RANDOM-$(date +%s)"
TCTI_OPT="device:${TPM_DEV}"

ROUNDTRIP=$(echo -n "$SECRET_DATA" | \
    cred-encrypt -k "$PUBKEY_FILE" -p "pipeline/test1.key" -m 0640 | \
    cred-decrypt -c "$TPM_HANDLE" -p "pipeline/test1.key" -m 0640 -k "$PUBKEY_FILE" -T "$TCTI_OPT")

if [ "$ROUNDTRIP" != "$SECRET_DATA" ]; then
    echo "FAIL: Pipeline round-trip mismatched: expected '$SECRET_DATA', got '$ROUNDTRIP'" >&2
    exit 1
fi

# 2. Pipe to backing store and read via mounted FUSE filesystem
MOUNTED_DATA="pipeline-to-mount-$RANDOM"
echo -n "$MOUNTED_DATA" | \
    cred-encrypt -k "$PUBKEY_FILE" -p "pipe_mounted.txt" -m 0644 -o "${SOURCE_DIR}/pipe_mounted.txt"
chown root:root "${SOURCE_DIR}/pipe_mounted.txt"
chmod 0644 "${SOURCE_DIR}/pipe_mounted.txt"

FUSE_READ=$(cat "${MOUNT_DIR}/pipe_mounted.txt")
rm -f "${SOURCE_DIR}/pipe_mounted.txt"

if [ "$FUSE_READ" != "$MOUNTED_DATA" ]; then
    echo "FAIL: File created via stdin pipeline read incorrectly via FUSE mount" >&2
    exit 1
fi

# 3. Stream 64KB binary through pipes
LARGE_TMP=$(mktemp)
head -c 65536 /dev/urandom > "$LARGE_TMP"

LARGE_OUT_TMP=$(mktemp)
cat "$LARGE_TMP" | \
    cred-encrypt -k "$PUBKEY_FILE" -p "pipeline/large.bin" -m 0600 | \
    cred-decrypt -c "$TPM_HANDLE" -p "pipeline/large.bin" -m 0600 -k "$PUBKEY_FILE" -T "$TCTI_OPT" \
    > "$LARGE_OUT_TMP"

if ! cmp -s "$LARGE_TMP" "$LARGE_OUT_TMP"; then
    echo "FAIL: 64KB binary stream mismatch" >&2
    rm -f "$LARGE_TMP" "$LARGE_OUT_TMP"
    exit 1
fi
rm -f "$LARGE_TMP" "$LARGE_OUT_TMP"

echo "  -> [Case 11] PASS"
