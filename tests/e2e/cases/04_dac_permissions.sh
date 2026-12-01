#!/bin/bash
set -euo pipefail

echo "  -> [Case 04] POSIX DAC mode enforcement (0400 root-only)"

PLAIN_DATA="root-exclusive-credential-$RANDOM"
PLAIN_FILE=$(mktemp)
echo -n "$PLAIN_DATA" > "$PLAIN_FILE"

# Encrypt with 0400 permissions bound into metadata AAD
cred-encrypt -k "$PUBKEY_FILE" -p "case04_rootonly.txt" -m 0400 -i "$PLAIN_FILE" -o "${SOURCE_DIR}/case04_rootonly.txt"
chown root:root "${SOURCE_DIR}/case04_rootonly.txt"
chmod 0400 "${SOURCE_DIR}/case04_rootonly.txt"

# 1. Root must be able to read it
ROOT_READ=$(cat "${MOUNT_DIR}/case04_rootonly.txt")
if [ "$ROOT_READ" != "$PLAIN_DATA" ]; then
    echo "FAIL: Root failed to read 0400 credential" >&2
    rm -f "$PLAIN_FILE" "${SOURCE_DIR}/case04_rootonly.txt"
    exit 1
fi

# 2. System user (UID < 1000) must be denied by DAC because file is 0400 root-owned
if su -s /bin/sh "$TEST_DAEMON_USER" -c "cat '${MOUNT_DIR}/case04_rootonly.txt'" 2>/dev/null; then
    echo "FAIL: Non-root system daemon was able to read 0400 root-only credential!" >&2
    rm -f "$PLAIN_FILE" "${SOURCE_DIR}/case04_rootonly.txt"
    exit 1
fi

rm -f "$PLAIN_FILE" "${SOURCE_DIR}/case04_rootonly.txt"
echo "  -> [Case 04] PASS (Root allowed, daemon DAC-denied as expected)"
