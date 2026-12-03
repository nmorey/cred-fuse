#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/common.sh"

FUSE_EXE="$1"
BINARY_DIR="$2"
load_context "$BINARY_DIR"

DECRYPT_BIN="${BINARY_DIR}/cred-decrypt"
ENCRYPT_BIN="${BINARY_DIR}/cred-encrypt"

echo "=== 1. Test Single-Recipient Inspect ==="
echo -n "test-inspect-secret" > "${WORKDIR}/secret.txt"
"${ENCRYPT_BIN}" -k "${WORKDIR}/tpm_pub.pem" -p "inspect/test.key" -m 0640 \
    -i "${WORKDIR}/secret.txt" -o "${WORKDIR}/inspect_single.enc"

OUT=$("${DECRYPT_BIN}" -I -i "${WORKDIR}/inspect_single.enc")
echo "$OUT" | grep -q "Format: CRED_ENV v3"
echo "$OUT" | grep -q "Payload length: 19 bytes"
echo "$OUT" | grep -q "Recipients: 1"
echo "$OUT" | grep -q "\[0\] Key ID:"
echo "TEST: Single-recipient basic inspection: Success"

echo "=== 2. Test Public Key Matching (-k) ==="
OUT_MATCH=$("${DECRYPT_BIN}" -I -i "${WORKDIR}/inspect_single.enc" -k "${WORKDIR}/tpm_pub.pem")
echo "$OUT_MATCH" | grep -q "(MATCHES -k)"
echo "TEST: Pinned key match: Success"

openssl ecparam -name prime256v1 -genkey -noout 2>/dev/null | openssl ec -pubout -out "${WORKDIR}/other_pub.pem" 2>/dev/null
chmod 644 "${WORKDIR}/other_pub.pem"

OUT_NOMATCH=$("${DECRYPT_BIN}" -I -i "${WORKDIR}/inspect_single.enc" -k "${WORKDIR}/other_pub.pem")
echo "$OUT_NOMATCH" | grep -q "Notice: Public key from -k does not match any recipient in this envelope."
echo "TEST: Mismatched pinned key notice: Success"

echo "=== 3. Test Multi-Recipient Inspect ==="
"${ENCRYPT_BIN}" -k "${WORKDIR}/tpm_pub.pem" -k "${WORKDIR}/other_pub.pem" \
    -p "inspect/multi.key" -m 0600 -i "${WORKDIR}/secret.txt" -o "${WORKDIR}/inspect_multi.enc"

OUT_MULTI=$("${DECRYPT_BIN}" -I -i "${WORKDIR}/inspect_multi.enc" -k "${WORKDIR}/other_pub.pem")
echo "$OUT_MULTI" | grep -q "Format: CRED_ENV v3"
echo "$OUT_MULTI" | grep -q "Recipients: 2"
echo "$OUT_MULTI" | grep -q "\[1\] Key ID:.*(MATCHES -k)"
echo "TEST: Multi-recipient inspection with key match: Success"

echo "=== 4. Test Stdin and Positional Arguments ==="
OUT_STDIN=$(cat "${WORKDIR}/inspect_single.enc" | "${DECRYPT_BIN}" -I)
echo "$OUT_STDIN" | grep -q "Format: CRED_ENV v3"
echo "TEST: Inspect via stdin: Success"

OUT_POS=$("${DECRYPT_BIN}" -I "${WORKDIR}/inspect_single.enc")
echo "$OUT_POS" | grep -q "Format: CRED_ENV v3"
echo "TEST: Inspect via positional argument: Success"

echo "=== 5. Test Invalid Envelopes ==="
echo "garbage-not-an-envelope" > "${WORKDIR}/bad.enc"
if "${DECRYPT_BIN}" -I -i "${WORKDIR}/bad.enc" >/dev/null 2>&1; then
    echo "ERROR: Inspect should fail on corrupted/garbage file"
    exit 1
fi
echo "TEST: Rejection of invalid envelope: Success"

echo "ALL INSPECT TESTS PASSED."
