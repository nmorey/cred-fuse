#!/bin/bash
set -euo pipefail

echo "  -> [Case 03] Non-system user lockout policy (UID >= 1000)"

PLAIN_DATA="top-secret-lockout-check-$RANDOM"
PLAIN_FILE=$(mktemp)
echo -n "$PLAIN_DATA" > "$PLAIN_FILE"

cred-encrypt -k "$PUBKEY_FILE" -p "case03.txt" -m 0644 -i "$PLAIN_FILE" -o "${SOURCE_DIR}/case03.txt"
chown root:root "${SOURCE_DIR}/case03.txt"
chmod 0644 "${SOURCE_DIR}/case03.txt"

if su -s /bin/sh "$TEST_REGULAR_USER" -c "cat '${MOUNT_DIR}/case03.txt'" 2>/dev/null; then
    echo "FAIL: Security policy breach! Non-system user was able to access credential." >&2
    rm -f "$PLAIN_FILE" "${SOURCE_DIR}/case03.txt"
    exit 1
fi

rm -f "$PLAIN_FILE" "${SOURCE_DIR}/case03.txt"
echo "  -> [Case 03] PASS (Access denied as expected)"
