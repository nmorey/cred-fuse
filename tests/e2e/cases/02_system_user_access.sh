#!/bin/bash
set -euo pipefail

echo "  -> [Case 02] System daemon user access (UID < 1000)"

PLAIN_DATA="system-daemon-secret-content-$RANDOM"
PLAIN_FILE=$(mktemp)
echo -n "$PLAIN_DATA" > "$PLAIN_FILE"

cred-encrypt -k "$PUBKEY_FILE" -p "case02.txt" -m 0644 -i "$PLAIN_FILE" -o "${SOURCE_DIR}/case02.txt"
chown root:root "${SOURCE_DIR}/case02.txt"
chmod 0644 "${SOURCE_DIR}/case02.txt"

READ_BACK=$(su -s /bin/sh "$TEST_DAEMON_USER" -c "cat '${MOUNT_DIR}/case02.txt'")
rm -f "$PLAIN_FILE" "${SOURCE_DIR}/case02.txt"

if [ "$READ_BACK" != "$PLAIN_DATA" ]; then
    echo "FAIL: System user received incorrect decrypted data: '$READ_BACK'" >&2
    exit 1
fi

echo "  -> [Case 02] PASS"
