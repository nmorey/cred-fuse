#!/bin/bash
set -euo pipefail

echo "  -> [Case 09] Dynamic file addition, nested directories, and readdir"

TMP_DIR=$(mktemp -d -t cred-fuse-dyn-XXXXXX)
cleanup() {
    rm -rf "$TMP_DIR"
    rm -rf "${SOURCE_DIR}/nested" "${SOURCE_DIR}/batch"
    rm -f "${SOURCE_DIR}/dyn_add.txt" "${SOURCE_DIR}/plain_unenc.txt"
}
trap cleanup EXIT

PLAIN_DATA="dynamic-addition-$RANDOM"
PLAIN_FILE="${TMP_DIR}/plain.txt"
echo -n "$PLAIN_DATA" > "$PLAIN_FILE"

# 1. Dynamically add file to source while FUSE is already mounted
cred-encrypt -k "$PUBKEY_FILE" -p "dyn_add.txt" -m 0644 -i "$PLAIN_FILE" -o "${SOURCE_DIR}/dyn_add.txt"
chown root:root "${SOURCE_DIR}/dyn_add.txt"
chmod 0644 "${SOURCE_DIR}/dyn_add.txt"

READ_BACK=$(cat "${MOUNT_DIR}/dyn_add.txt")
if [ "$READ_BACK" != "$PLAIN_DATA" ]; then
    echo "FAIL: Dynamically added file returned incorrect content" >&2
    exit 1
fi

# 2. Nested subdirectories: nested/deep/dir/secret.txt
mkdir -p "${SOURCE_DIR}/nested/deep/dir"
chmod 0755 "${SOURCE_DIR}/nested" "${SOURCE_DIR}/nested/deep" "${SOURCE_DIR}/nested/deep/dir"

NESTED_DATA="nested-secret-content-$RANDOM"
NESTED_PLAIN="${TMP_DIR}/nested_plain.txt"
echo -n "$NESTED_DATA" > "$NESTED_PLAIN"

cred-encrypt -k "$PUBKEY_FILE" -p "nested/deep/dir/secret.txt" -m 0644 -i "$NESTED_PLAIN" -o "${SOURCE_DIR}/nested/deep/dir/secret.txt"
chown root:root "${SOURCE_DIR}/nested/deep/dir/secret.txt"
chmod 0644 "${SOURCE_DIR}/nested/deep/dir/secret.txt"

READ_NESTED=$(cat "${MOUNT_DIR}/nested/deep/dir/secret.txt")
if [ "$READ_NESTED" != "$NESTED_DATA" ]; then
    echo "FAIL: Nested directory file read failed (expected: '$NESTED_DATA', got: '$READ_NESTED')" >&2
    exit 1
fi

# 3. Directory listing (readdir) with multiple files
mkdir -p "${SOURCE_DIR}/batch"
chmod 0755 "${SOURCE_DIR}/batch"
for i in {1..10}; do
    echo -n "batch-secret-$i" > "${TMP_DIR}/b_$i.txt"
    cred-encrypt -k "$PUBKEY_FILE" -p "batch/f_${i}.txt" -m 0644 -i "${TMP_DIR}/b_$i.txt" -o "${SOURCE_DIR}/batch/f_${i}.txt"
    chmod 0644 "${SOURCE_DIR}/batch/f_${i}.txt"
done

COUNT=$(ls -1 "${MOUNT_DIR}/batch" | wc -l)
if [ "$COUNT" -ne 10 ]; then
    echo "FAIL: Expected 10 files in batch dir, got $COUNT" >&2
    exit 1
fi

# Verify content of one of the batch files
READ_B5=$(cat "${MOUNT_DIR}/batch/f_5.txt")
if [ "$READ_B5" != "batch-secret-5" ]; then
    echo "FAIL: Batch file content mismatch: '$READ_B5'" >&2
    exit 1
fi

# 4. Dynamic deletion of file in source directory
rm -f "${SOURCE_DIR}/dyn_add.txt"
if cat "${MOUNT_DIR}/dyn_add.txt" 2>/dev/null; then
    echo "FAIL: Deleted file still readable on mount!" >&2
    exit 1
fi

# 5. Non-encrypted file in source directory does not crash mount
echo "unencrypted-data" > "${SOURCE_DIR}/plain_unenc.txt"
chmod 0644 "${SOURCE_DIR}/plain_unenc.txt"

if cat "${MOUNT_DIR}/plain_unenc.txt" 2>/dev/null; then
    echo "FAIL: Plain unencrypted file was read through mount!" >&2
    exit 1
fi

# Ensure mount is still alive and healthy
READ_NESTED_AGAIN=$(cat "${MOUNT_DIR}/nested/deep/dir/secret.txt")
if [ "$READ_NESTED_AGAIN" != "$NESTED_DATA" ]; then
    echo "FAIL: Mount became unhealthy after encountering invalid file" >&2
    exit 1
fi

echo "  -> [Case 09] PASS"
