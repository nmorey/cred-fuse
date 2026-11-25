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

# 1. Generate two extra RSA-2048 keys to simulate hosts in a cluster
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "${WORKDIR}/hostB_priv.pem" 2>/dev/null
openssl rsa -pubout -in "${WORKDIR}/hostB_priv.pem" -out "${WORKDIR}/hostB_pub.pem" 2>/dev/null

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "${WORKDIR}/hostC_priv.pem" 2>/dev/null
openssl rsa -pubout -in "${WORKDIR}/hostC_priv.pem" -out "${WORKDIR}/hostC_pub.pem" 2>/dev/null

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "${WORKDIR}/hostD_priv.pem" 2>/dev/null
openssl rsa -pubout -in "${WORKDIR}/hostD_priv.pem" -out "${WORKDIR}/hostD_pub.pem" 2>/dev/null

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

echo "Testing that legacy CRED_ENV v2 file is obsoleted in FUSE mount..."
"${CRED_ENCRYPT}" -V 2 -k "${WORKDIR}/tpm_pub.pem" -p "legacy_v2.cred" -m 0644 -i "${WORKDIR}/multi_plain.txt" -o "${WORKDIR}/source/legacy_v2.cred"
chmod 0644 "${WORKDIR}/source/legacy_v2.cred"

if [ -e "${WORKDIR}/credentials/legacy_v2.cred" ]; then
    echo "ERROR: Legacy v2 file appeared in FUSE mount (should be rejected/obsolete)"
    exit 1
fi
echo "TEST: Legacy v2 rejection in FUSE mount: Success"

echo "Testing that legacy CRED_ENV v2 file can still be decrypted by cred-decrypt CLI..."
DECRYPTED_V2=$("${CRED_DECRYPT}" -c 0x81010002 -p "legacy_v2.cred" -m 0644 -k "${WORKDIR}/tpm_pub.pem" -T "$TCTI_ARG" -i "${WORKDIR}/source/legacy_v2.cred" 2>/dev/null)
if [ "$DECRYPTED_V2" != "cluster-wide-secret-password-xyz" ]; then
    echo "ERROR: cred-decrypt CLI failed to decrypt legacy v2 credential"
    exit 1
fi
echo "TEST: Backward-compatible v2 CLI decryption: Success"

echo "All multi-recipient tests passed successfully!"
