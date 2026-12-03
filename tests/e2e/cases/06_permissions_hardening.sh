#!/bin/bash
set -euo pipefail

echo "  -> [Case 06] Permission masking and filesystem hardening"

TMP_DIR=$(mktemp -d -t cred-fuse-perms-XXXXXX)
cleanup() {
    rm -rf "$TMP_DIR"
    rm -rf "${SOURCE_DIR}/sub755" "${SOURCE_DIR}/bad_dir"
    rm -f "${SOURCE_DIR}/case06_644.txt" \
          "${SOURCE_DIR}/case06_400.txt" \
          "${SOURCE_DIR}/case06_suid.txt"
}
trap cleanup EXIT

PLAIN_FILE="${TMP_DIR}/plain.txt"
echo -n "permission-test-secret" > "$PLAIN_FILE"

# 1. 0644 encrypted file has write bits stripped on mount -> 0444
cred-encrypt -k "$PUBKEY_FILE" -p "case06_644.txt" -m 0644 -i "$PLAIN_FILE" -o "${SOURCE_DIR}/case06_644.txt"
chown root:root "${SOURCE_DIR}/case06_644.txt"
chmod 0644 "${SOURCE_DIR}/case06_644.txt"

MODE_644=$(stat -c "%a" "${MOUNT_DIR}/case06_644.txt")
if [ "$MODE_644" != "444" ]; then
    echo "FAIL: Mode 0644 was not stripped to 444 (got: $MODE_644)" >&2
    exit 1
fi

# 2. 0400 encrypted file maintains 0400
cred-encrypt -k "$PUBKEY_FILE" -p "case06_400.txt" -m 0400 -i "$PLAIN_FILE" -o "${SOURCE_DIR}/case06_400.txt"
chown root:root "${SOURCE_DIR}/case06_400.txt"
chmod 0400 "${SOURCE_DIR}/case06_400.txt"

MODE_400=$(stat -c "%a" "${MOUNT_DIR}/case06_400.txt")
if [ "$MODE_400" != "400" ]; then
    echo "FAIL: Mode 0400 was not preserved as 400 (got: $MODE_400)" >&2
    exit 1
fi

# 3. SUID/exec bits stripped (04755 -> 0444)
cred-encrypt -k "$PUBKEY_FILE" -p "case06_suid.txt" -m 04755 -i "$PLAIN_FILE" -o "${SOURCE_DIR}/case06_suid.txt"
chown root:root "${SOURCE_DIR}/case06_suid.txt"
chmod 04755 "${SOURCE_DIR}/case06_suid.txt"

MODE_SUID=$(stat -c "%a" "${MOUNT_DIR}/case06_suid.txt")
if [ "$MODE_SUID" != "444" ]; then
    echo "FAIL: SUID/exec bits not stripped from 04755 (got: $MODE_SUID, expected: 444)" >&2
    exit 1
fi

# 4. Directory permissions masked (0755 -> 0555)
mkdir -p "${SOURCE_DIR}/sub755"
chmod 0755 "${SOURCE_DIR}/sub755"

MODE_DIR=$(stat -c "%a" "${MOUNT_DIR}/sub755")
if [ "$MODE_DIR" != "555" ]; then
    echo "FAIL: Directory mode 0755 was not masked to 555 (got: $MODE_DIR)" >&2
    exit 1
fi

# 5. Read-only filesystem enforcement (writes / creates / unlinks fail with EROFS)
if touch "${MOUNT_DIR}/should_fail.txt" 2>/dev/null; then
    echo "FAIL: touch succeeded on read-only mount!" >&2
    exit 1
fi

if mkdir "${MOUNT_DIR}/fail_dir" 2>/dev/null; then
    echo "FAIL: mkdir succeeded on read-only mount!" >&2
    exit 1
fi

if rm -f "${MOUNT_DIR}/case06_644.txt" 2>/dev/null; then
    echo "FAIL: rm succeeded on read-only mount!" >&2
    exit 1
fi

# 6. Group/world-writable source file rejection (0666 or 0777 rejected with EACCES)
chmod 0666 "${SOURCE_DIR}/case06_644.txt"
if cat "${MOUNT_DIR}/case06_644.txt" 2>/dev/null; then
    echo "FAIL: World-writable source file (0666) was not rejected!" >&2
    exit 1
fi
chmod 0644 "${SOURCE_DIR}/case06_644.txt"

# 7. Group/world-writable directory rejection (0777 rejected with EACCES)
mkdir -p "${SOURCE_DIR}/bad_dir"
chmod 0777 "${SOURCE_DIR}/bad_dir"
if ls "${MOUNT_DIR}/bad_dir" 2>/dev/null; then
    echo "FAIL: World-writable source directory (0777) was not rejected!" >&2
    exit 1
fi

# 8. Rejection of un-allowlisted mount options (rootmode=0777, user_id=100, unknown_opt)
MNT_FAKE="${TMP_DIR}/fake_mount"
mkdir -p "$MNT_FAKE"
for unk_opt in rootmode=0777 user_id=100 auto_unmount bogus_option; do
    if mount.cred-fuse "$SOURCE_DIR" "$MNT_FAKE" -o "ro,default_permissions,${unk_opt},tpm_handle=${TPM_HANDLE},tpm_pubkey=${PUBKEY_FILE}" 2>/dev/null; then
        echo "FAIL: mount.cred-fuse accepted un-allowlisted mount option '${unk_opt}'!" >&2
        umount "$MNT_FAKE" 2>/dev/null || true
        exit 1
    fi
done
rmdir "$MNT_FAKE"

echo "  -> [Case 06] PASS"
