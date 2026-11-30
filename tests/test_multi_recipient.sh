#!/bin/bash
set -e
FUSE_EXE="$1"
BINARY_DIR="$2"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/common.sh"

load_context "${BINARY_DIR}"

# Clear any previous test vectors
rm -rf "${WORKDIR}/source"/*

CRED_ENCRYPT="${BINARY_DIR}/cred-encrypt"
CRED_DECRYPT="${BINARY_DIR}/cred-decrypt"

echo -n "cluster-wide-secret-password-xyz" > "${WORKDIR}/multi_plain.txt"

# 1. Generate extra ECC NIST P-256 keys to simulate hosts in a cluster
openssl ecparam -name prime256v1 -genkey -noout -out "${WORKDIR}/hostB_priv.pem" 2>/dev/null
openssl ec -in "${WORKDIR}/hostB_priv.pem" -pubout -out "${WORKDIR}/hostB_pub.pem" 2>/dev/null

openssl ecparam -name prime256v1 -genkey -noout -out "${WORKDIR}/hostC_priv.pem" 2>/dev/null
openssl ec -in "${WORKDIR}/hostC_priv.pem" -pubout -out "${WORKDIR}/hostC_pub.pem" 2>/dev/null

openssl ecparam -name prime256v1 -genkey -noout -out "${WORKDIR}/hostD_priv.pem" 2>/dev/null
openssl ec -in "${WORKDIR}/hostD_priv.pem" -pubout -out "${WORKDIR}/hostD_pub.pem" 2>/dev/null

echo "Testing multi-recipient encryption with cred-encrypt (3 recipients)..."
"${CRED_ENCRYPT}" \
    -k "${WORKDIR}/tpm_pub.pem" \
    -k "${WORKDIR}/hostB_pub.pem" \
    -k "${WORKDIR}/hostC_pub.pem" \
    -p "cluster.secret" -m 0644 \
    -i "${WORKDIR}/multi_plain.txt" -o "${WORKDIR}/source/cluster.secret"
chmod 0644 "${WORKDIR}/source/cluster.secret"

echo "Testing decryption with Primary Host A (TPM key)..."
DECRYPTED_A=$("${CRED_DECRYPT}" -c 0x81010002 -p "cluster.secret" -m 0644 -k "${WORKDIR}/tpm_pub.pem" -T "$TCTI_ARG" -i "${WORKDIR}/source/cluster.secret")
if [ "$DECRYPTED_A" != "cluster-wide-secret-password-xyz" ]; then
    echo "ERROR: Primary Host A failed to decrypt multi-recipient envelope"
    exit 1
fi
echo "TEST: Primary Host A decryption: Success"

echo "Testing rejection of non-recipient Host D..."
if "${CRED_DECRYPT}" -c 0x81010002 -p "cluster.secret" -m 0644 -k "${WORKDIR}/hostD_pub.pem" -T "$TCTI_ARG" -i "${WORKDIR}/source/cluster.secret" 2>/dev/null; then
    echo "ERROR: Unauthorized Host D was able to decrypt multi-recipient envelope"
    exit 1
fi
echo "TEST: Non-recipient rejection: Success"

# Start FUSE mount configured for Host A
start_fuse "${FUSE_EXE}"

echo "Testing transparent FUSE access to multi-recipient credential..."
FUSE_CONTENT=$(cat "${WORKDIR}/credentials/cluster.secret")
if [ "$FUSE_CONTENT" != "cluster-wide-secret-password-xyz" ]; then
    echo "ERROR: FUSE mount returned incorrect content for multi-recipient credential"
    exit 1
fi
echo "TEST: Transparent FUSE multi-recipient read: Success"

echo "All multi-recipient tests passed successfully!"
