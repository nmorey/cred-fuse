#!/bin/bash
set -euo pipefail

echo "  -> [Case 01] Valid credential encryption and decryption"

PLAIN_DATA="payload-data-valid-decryption-$RANDOM"
PLAIN_FILE=$(mktemp)
echo -n "$PLAIN_DATA" > "$PLAIN_FILE"

cred-encrypt -k "$PUBKEY_FILE" -p "case01.txt" -m 0644 -i "$PLAIN_FILE" -o "${SOURCE_DIR}/case01.txt"
chown root:root "${SOURCE_DIR}/case01.txt"
chmod 0644 "${SOURCE_DIR}/case01.txt"

READ_BACK=$(cat "${MOUNT_DIR}/case01.txt")
rm -f "$PLAIN_FILE" "${SOURCE_DIR}/case01.txt"

if [ "$READ_BACK" != "$PLAIN_DATA" ]; then
    echo "FAIL: Expected '$PLAIN_DATA', got '$READ_BACK'" >&2
    exit 1
fi

echo "  -> [Case 01] PASS"
