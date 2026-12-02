#!/bin/bash
set -euo pipefail

echo "  -> [Case 08] File size boundaries and maximum limits"

TMP_DIR=$(mktemp -d -t cred-fuse-sizes-XXXXXX)
cleanup() {
    rm -rf "$TMP_DIR"
    rm -f "${SOURCE_DIR}/size_0.txt" \
          "${SOURCE_DIR}/size_1.txt" \
          "${SOURCE_DIR}/size_max.txt" \
          "${SOURCE_DIR}/size_over.txt"
}
trap cleanup EXIT

# 1. 0-byte plaintext (empty file): cred-encrypt must reject empty input
PLAIN_0="${TMP_DIR}/plain_0.txt"
touch "$PLAIN_0"

if cred-encrypt -k "$PUBKEY_FILE" -p "size_0.txt" -m 0644 -i "$PLAIN_0" -o "${SOURCE_DIR}/size_0.txt" 2>/dev/null; then
    echo "FAIL: cred-encrypt accepted 0-byte empty file (should have been rejected)!" >&2
    exit 1
fi

# 2. 1-byte plaintext
PLAIN_1="${TMP_DIR}/plain_1.txt"
echo -n "Z" > "$PLAIN_1"

cred-encrypt -k "$PUBKEY_FILE" -p "size_1.txt" -m 0644 -i "$PLAIN_1" -o "${SOURCE_DIR}/size_1.txt"
chown root:root "${SOURCE_DIR}/size_1.txt"
chmod 0644 "${SOURCE_DIR}/size_1.txt"

READ_1_SZ=$(stat -c "%s" "${MOUNT_DIR}/size_1.txt")
if [ "$READ_1_SZ" -ne 1 ]; then
    echo "FAIL: 1-byte file stat size is $READ_1_SZ, expected 1" >&2
    exit 1
fi
READ_1_DATA=$(cat "${MOUNT_DIR}/size_1.txt")
if [ "$READ_1_DATA" != "Z" ]; then
    echo "FAIL: 1-byte file content mismatch (got: '$READ_1_DATA')" >&2
    exit 1
fi

# 3. Maximum allowed size: 65536 bytes (64 KB)
PLAIN_MAX="${TMP_DIR}/plain_max.bin"
head -c 65536 /dev/urandom > "$PLAIN_MAX"

cred-encrypt -k "$PUBKEY_FILE" -p "size_max.txt" -m 0644 -i "$PLAIN_MAX" -o "${SOURCE_DIR}/size_max.txt"
chown root:root "${SOURCE_DIR}/size_max.txt"
chmod 0644 "${SOURCE_DIR}/size_max.txt"

READ_MAX_SZ=$(stat -c "%s" "${MOUNT_DIR}/size_max.txt")
if [ "$READ_MAX_SZ" -ne 65536 ]; then
    echo "FAIL: 64KB file stat size is $READ_MAX_SZ, expected 65536" >&2
    exit 1
fi
if ! cmp -s "$PLAIN_MAX" "${MOUNT_DIR}/size_max.txt"; then
    echo "FAIL: 64KB decrypted content mismatch" >&2
    exit 1
fi

# 4. Exceeding maximum allowed size: 65537 bytes (64 KB + 1 byte)
PLAIN_OVER="${TMP_DIR}/plain_over.bin"
head -c 65537 /dev/urandom > "$PLAIN_OVER"

if cred-encrypt -k "$PUBKEY_FILE" -p "size_over.txt" -m 0644 -i "$PLAIN_OVER" -o "${SOURCE_DIR}/size_over.txt" 2>/dev/null; then
    echo "FAIL: cred-encrypt accepted input exceeding MAX_ALLOWED_FILE_SIZE (65536)!" >&2
    exit 1
fi

echo "  -> [Case 08] PASS"
