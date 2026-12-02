#!/bin/bash
set -euo pipefail

echo "  -> [Case 05] Multi-tenant / Multi-recipient encryption"

TMP_DIR=$(mktemp -d -t cred-fuse-multitenant-XXXXXX)
cleanup() {
    rm -rf "$TMP_DIR"
    rm -f "${SOURCE_DIR}/multi_first.txt" \
          "${SOURCE_DIR}/multi_second.txt" \
          "${SOURCE_DIR}/multi_third.txt" \
          "${SOURCE_DIR}/multi_unauthorized.txt"
}
trap cleanup EXIT

TENANT_B_PRIV="${TMP_DIR}/tenantB_priv.pem"
TENANT_B_PUB="${TMP_DIR}/tenantB_pub.pem"
openssl ecparam -name prime256v1 -genkey -noout -out "$TENANT_B_PRIV" 2>/dev/null
openssl ec -in "$TENANT_B_PRIV" -pubout -out "$TENANT_B_PUB" 2>/dev/null

TENANT_C_PRIV="${TMP_DIR}/tenantC_priv.pem"
TENANT_C_PUB="${TMP_DIR}/tenantC_pub.pem"
openssl ecparam -name prime256v1 -genkey -noout -out "$TENANT_C_PRIV" 2>/dev/null
openssl ec -in "$TENANT_C_PRIV" -pubout -out "$TENANT_C_PUB" 2>/dev/null

PLAIN_1="multi-tenant-payload-first-$RANDOM"
PLAIN_FILE_1="${TMP_DIR}/plain1.txt"
echo -n "$PLAIN_1" > "$PLAIN_FILE_1"

# 1. TPM is the FIRST tenant
echo "     Testing when mount.cred-fuse is 1st recipient..."
cred-encrypt \
    -k "$PUBKEY_FILE" \
    -k "$TENANT_B_PUB" \
    -p "multi_first.txt" -m 0644 \
    -i "$PLAIN_FILE_1" -o "${SOURCE_DIR}/multi_first.txt"
chown root:root "${SOURCE_DIR}/multi_first.txt"
chmod 0644 "${SOURCE_DIR}/multi_first.txt"

READ_1=$(cat "${MOUNT_DIR}/multi_first.txt")
if [ "$READ_1" != "$PLAIN_1" ]; then
    echo "FAIL: Expected '$PLAIN_1', got '$READ_1' (1st tenant)" >&2
    exit 1
fi

# 2. TPM is the SECOND tenant
echo "     Testing when mount.cred-fuse is 2nd recipient..."
PLAIN_2="multi-tenant-payload-second-$RANDOM"
PLAIN_FILE_2="${TMP_DIR}/plain2.txt"
echo -n "$PLAIN_2" > "$PLAIN_FILE_2"

cred-encrypt \
    -k "$TENANT_B_PUB" \
    -k "$PUBKEY_FILE" \
    -p "multi_second.txt" -m 0644 \
    -i "$PLAIN_FILE_2" -o "${SOURCE_DIR}/multi_second.txt"
chown root:root "${SOURCE_DIR}/multi_second.txt"
chmod 0644 "${SOURCE_DIR}/multi_second.txt"

READ_2=$(cat "${MOUNT_DIR}/multi_second.txt")
if [ "$READ_2" != "$PLAIN_2" ]; then
    echo "FAIL: Expected '$PLAIN_2', got '$READ_2' (2nd tenant)" >&2
    exit 1
fi

# 3. TPM is the THIRD tenant
echo "     Testing when mount.cred-fuse is 3rd recipient out of 3..."
PLAIN_3="multi-tenant-payload-third-$RANDOM"
PLAIN_FILE_3="${TMP_DIR}/plain3.txt"
echo -n "$PLAIN_3" > "$PLAIN_FILE_3"

cred-encrypt \
    -k "$TENANT_B_PUB" \
    -k "$TENANT_C_PUB" \
    -k "$PUBKEY_FILE" \
    -p "multi_third.txt" -m 0644 \
    -i "$PLAIN_FILE_3" -o "${SOURCE_DIR}/multi_third.txt"
chown root:root "${SOURCE_DIR}/multi_third.txt"
chmod 0644 "${SOURCE_DIR}/multi_third.txt"

READ_3=$(cat "${MOUNT_DIR}/multi_third.txt")
if [ "$READ_3" != "$PLAIN_3" ]; then
    echo "FAIL: Expected '$PLAIN_3', got '$READ_3' (3rd tenant)" >&2
    exit 1
fi

# 4. Negative test: Envelope with only Tenant B & C (TPM is unauthorized)
echo "     Testing rejection when host is not among recipients..."
PLAIN_UNAUTH="unauthorized-secret-$RANDOM"
PLAIN_FILE_UNAUTH="${TMP_DIR}/plain_unauth.txt"
echo -n "$PLAIN_UNAUTH" > "$PLAIN_FILE_UNAUTH"

cred-encrypt \
    -k "$TENANT_B_PUB" \
    -k "$TENANT_C_PUB" \
    -p "multi_unauthorized.txt" -m 0644 \
    -i "$PLAIN_FILE_UNAUTH" -o "${SOURCE_DIR}/multi_unauthorized.txt"
chown root:root "${SOURCE_DIR}/multi_unauthorized.txt"
chmod 0644 "${SOURCE_DIR}/multi_unauthorized.txt"

if cat "${MOUNT_DIR}/multi_unauthorized.txt" 2>/dev/null; then
    echo "FAIL: Non-recipient was able to read unauthorized credential!" >&2
    exit 1
fi

# 5. Envelope inspection validation
echo "     Validating metadata inspection via cred-decrypt -I..."
INSPECT_OUT=$(cred-decrypt -I -i "${SOURCE_DIR}/multi_second.txt")
if ! echo "$INSPECT_OUT" | grep -q "Recipients: 2"; then
    echo "FAIL: Expected 'Recipients: 2' in inspect output: $INSPECT_OUT" >&2
    exit 1
fi

echo "  -> [Case 05] PASS"
