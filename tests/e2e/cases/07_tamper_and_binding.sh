#!/bin/bash
set -euo pipefail

echo "  -> [Case 07] Tamper detection and AAD metadata binding"

TMP_DIR=$(mktemp -d -t cred-fuse-tamper-XXXXXX)
cleanup() {
    rm -rf "$TMP_DIR"
    rm -f "${SOURCE_DIR}/case07_orig.txt" \
          "${SOURCE_DIR}/case07_swapped.txt" \
          "${SOURCE_DIR}/case07_mode.txt" \
          "${SOURCE_DIR}/case07_tampered.txt"
}
trap cleanup EXIT

PLAIN_DATA="tamper-proof-secret-data-$RANDOM"
PLAIN_FILE="${TMP_DIR}/plain.txt"
echo -n "$PLAIN_DATA" > "$PLAIN_FILE"

# 1. Path binding verification: copying encrypted file to different path should fail
cred-encrypt -k "$PUBKEY_FILE" -p "case07_orig.txt" -m 0644 -i "$PLAIN_FILE" -o "${SOURCE_DIR}/case07_orig.txt"
chown root:root "${SOURCE_DIR}/case07_orig.txt"
chmod 0644 "${SOURCE_DIR}/case07_orig.txt"

# Original path reads correctly
READ_ORIG=$(cat "${MOUNT_DIR}/case07_orig.txt")
if [ "$READ_ORIG" != "$PLAIN_DATA" ]; then
    echo "FAIL: Could not read original file" >&2
    exit 1
fi

# Swapped path must fail (relative path is bound into AAD)
cp "${SOURCE_DIR}/case07_orig.txt" "${SOURCE_DIR}/case07_swapped.txt"
chmod 0644 "${SOURCE_DIR}/case07_swapped.txt"

if cat "${MOUNT_DIR}/case07_swapped.txt" 2>/dev/null; then
    echo "FAIL: Cross-path substitution succeeded (path binding check bypassed)!" >&2
    exit 1
fi

# 2. Mode binding verification: changing file mode on disk breaks AAD verification
cred-encrypt -k "$PUBKEY_FILE" -p "case07_mode.txt" -m 0644 -i "$PLAIN_FILE" -o "${SOURCE_DIR}/case07_mode.txt"
chown root:root "${SOURCE_DIR}/case07_mode.txt"
chmod 0644 "${SOURCE_DIR}/case07_mode.txt"

READ_MODE=$(cat "${MOUNT_DIR}/case07_mode.txt")
if [ "$READ_MODE" != "$PLAIN_DATA" ]; then
    echo "FAIL: Could not read mode-bound file" >&2
    exit 1
fi

# Changing to 0600 on disk causes AAD mismatch (expected 0644)
chmod 0600 "${SOURCE_DIR}/case07_mode.txt"
if cat "${MOUNT_DIR}/case07_mode.txt" 2>/dev/null; then
    echo "FAIL: File was read despite disk mode mismatch with envelope AAD!" >&2
    exit 1
fi
chmod 0644 "${SOURCE_DIR}/case07_mode.txt"

# 3. Ciphertext byte tampering: corrupting ciphertext causes AES-GCM tag failure
cp "${SOURCE_DIR}/case07_orig.txt" "${SOURCE_DIR}/case07_tampered.txt"
chmod 0644 "${SOURCE_DIR}/case07_tampered.txt"

# Flip the last byte of the file (AES-GCM tag or ciphertext)
python3 -c "
with open('${SOURCE_DIR}/case07_tampered.txt', 'r+b') as f:
    f.seek(-1, 2)
    b = f.read(1)
    f.seek(-1, 2)
    f.write(bytes([b[0] ^ 0x01]))
" 2>/dev/null || {
    FILE_SZ=$(stat -c %s "${SOURCE_DIR}/case07_tampered.txt")
    LAST_BYTE_HEX=$(xxd -p -s $((FILE_SZ - 1)) -l 1 "${SOURCE_DIR}/case07_tampered.txt" 2>/dev/null || hexdump -s $((FILE_SZ - 1)) -n 1 -e '1/1 "%02x"' "${SOURCE_DIR}/case07_tampered.txt")
    FLIPPED_BYTE=$(printf "%02x" $(( 0x$LAST_BYTE_HEX ^ 1 )))
    printf "\\x${FLIPPED_BYTE}" | dd of="${SOURCE_DIR}/case07_tampered.txt" bs=1 seek=$((FILE_SZ - 1)) count=1 conv=notrunc 2>/dev/null
}

if cat "${MOUNT_DIR}/case07_tampered.txt" 2>/dev/null; then
    echo "FAIL: Tampered ciphertext was decrypted without AES-GCM tag error!" >&2
    exit 1
fi

# 4. Atomic file creation in cred-encrypt (O_EXCL refusal to overwrite existing file)
if cred-encrypt -k "$PUBKEY_FILE" -p "case07_orig.txt" -m 0644 -i "$PLAIN_FILE" -o "${SOURCE_DIR}/case07_orig.txt" 2>/dev/null; then
    echo "FAIL: cred-encrypt overwrote an existing file without O_EXCL failure!" >&2
    exit 1
fi

echo "  -> [Case 07] PASS"
