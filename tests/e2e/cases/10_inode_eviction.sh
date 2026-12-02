#!/bin/bash
set -euo pipefail

echo "  -> [Case 10] Inode table exhaustion and eviction under pressure"

cleanup() {
    rm -rf "${SOURCE_DIR}/evict_base.enc" \
           "${SOURCE_DIR}/many1" \
           "${SOURCE_DIR}/many2" \
           "${SOURCE_DIR}/many3"
}
trap cleanup EXIT

PLAIN_DATA="inode-pressure-secret-content-$RANDOM"
PLAIN_FILE=$(mktemp)
echo -n "$PLAIN_DATA" > "$PLAIN_FILE"

cred-encrypt -k "$PUBKEY_FILE" -p "evict_base.enc" -m 0644 -i "$PLAIN_FILE" -o "${SOURCE_DIR}/evict_base.enc"
chown root:root "${SOURCE_DIR}/evict_base.enc"
chmod 0644 "${SOURCE_DIR}/evict_base.enc"

echo "     Creating 3000 files in many1..."
mkdir -p "${SOURCE_DIR}/many1"
chmod 0755 "${SOURCE_DIR}/many1"

for i in $(seq 1 3000); do
    cp "${SOURCE_DIR}/evict_base.enc" "${SOURCE_DIR}/many1/file_${i}.enc"
done

# Create a specifically path-bound file in many1 to verify decryption after eviction
cred-encrypt -k "$PUBKEY_FILE" -p "many1/read_test.enc" -m 0644 -i "$PLAIN_FILE" -o "${SOURCE_DIR}/many1/read_test.enc"
chmod 0644 "${SOURCE_DIR}/many1/read_test.enc"
rm -f "$PLAIN_FILE"

echo "     Cloning to many2 and many3 (total >9000 entries > 8192 inode pool)..."
cp -a "${SOURCE_DIR}/many1" "${SOURCE_DIR}/many2"
cp -a "${SOURCE_DIR}/many1" "${SOURCE_DIR}/many3"

echo "     Triggering lookups on many1..."
ls "${MOUNT_DIR}/many1" > /dev/null
ls "${MOUNT_DIR}/many1" > /dev/null

echo "     Triggering lookups on many2..."
ls "${MOUNT_DIR}/many2" > /dev/null
ls "${MOUNT_DIR}/many2" > /dev/null

echo "     Verifying many3 under inode eviction pressure..."
NUM_FILES_3=$(ls -1 "${MOUNT_DIR}/many3" | wc -l)
if [ "$NUM_FILES_3" -ne 3001 ]; then
    echo "FAIL: Expected 3001 files in many3 under inode pressure, got $NUM_FILES_3" >&2
    exit 1
fi

echo "     Verifying many1 after eviction of many3..."
NUM_FILES_1=$(ls -1 "${MOUNT_DIR}/many1" | wc -l)
if [ "$NUM_FILES_1" -ne 3001 ]; then
    echo "FAIL: Expected 3001 files in many1 after eviction, got $NUM_FILES_1" >&2
    exit 1
fi

echo "     Verifying file decryption still succeeds after mass eviction..."
READ_EVICT=$(cat "${MOUNT_DIR}/many1/read_test.enc")
if [ "$READ_EVICT" != "$PLAIN_DATA" ]; then
    echo "FAIL: Post-eviction file decryption mismatch" >&2
    exit 1
fi

echo "  -> [Case 10] PASS"
