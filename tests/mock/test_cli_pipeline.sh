#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/common.sh"

FUSE_EXE="$1"
BINARY_DIR="$2"
load_context "$BINARY_DIR"

DECRYPT_BIN="${BINARY_DIR}/cred-decrypt"
ENCRYPT_BIN="${BINARY_DIR}/cred-encrypt"

echo "=== 1. Pure Stdin-to-Stdout Pipeline ==="
DATA_1="pure-pipe-credential-$RANDOM"
OUT_1=$(echo -n "$DATA_1" | "${ENCRYPT_BIN}" -k "${WORKDIR}/tpm_pub.pem" -p "pipe/data1" -m 0640 | \
        "${DECRYPT_BIN}" -c 0x81010002 -p "pipe/data1" -m 0640 -k "${WORKDIR}/tpm_pub.pem" -T "$TCTI_ARG")

if [ "$OUT_1" != "$DATA_1" ]; then
    echo "ERROR: Pipeline decrypted data mismatched (expected '$DATA_1', got '$OUT_1')"
    exit 1
fi
echo "TEST: Pure stdin-to-stdout pipe round-trip: Success"

echo "=== 2. Stdin Input to File Output ==="
DATA_2="stdin-to-file-$RANDOM"
echo -n "$DATA_2" | "${ENCRYPT_BIN}" -k "${WORKDIR}/tpm_pub.pem" -p "pipe/data2" -m 0600 -o "${WORKDIR}/pipe2.enc"
OUT_2=$("${DECRYPT_BIN}" -c 0x81010002 -p "pipe/data2" -m 0600 -k "${WORKDIR}/tpm_pub.pem" -T "$TCTI_ARG" -i "${WORKDIR}/pipe2.enc")

if [ "$OUT_2" != "$DATA_2" ]; then
    echo "ERROR: Stdin-to-file decrypted data mismatched"
    exit 1
fi
echo "TEST: Stdin to file output: Success"

echo "=== 3. File Input to Stdout ==="
DATA_3="file-to-stdout-$RANDOM"
echo -n "$DATA_3" > "${WORKDIR}/plain3.txt"
OUT_3=$("${ENCRYPT_BIN}" -k "${WORKDIR}/tpm_pub.pem" -p "pipe/data3" -m 0600 -i "${WORKDIR}/plain3.txt" | \
        "${DECRYPT_BIN}" -c 0x81010002 -p "pipe/data3" -m 0600 -k "${WORKDIR}/tpm_pub.pem" -T "$TCTI_ARG")

if [ "$OUT_3" != "$DATA_3" ]; then
    echo "ERROR: File-to-stdout decrypted data mismatched"
    exit 1
fi
echo "TEST: File input to stdout: Success"

echo "=== 4. Maximum Size (64 KB) Stream Pipeline ==="
head -c 65536 /dev/urandom > "${WORKDIR}/large_in.bin"
cat "${WORKDIR}/large_in.bin" | \
    "${ENCRYPT_BIN}" -k "${WORKDIR}/tpm_pub.pem" -p "pipe/large" -m 0644 | \
    "${DECRYPT_BIN}" -c 0x81010002 -p "pipe/large" -m 0644 -k "${WORKDIR}/tpm_pub.pem" -T "$TCTI_ARG" \
    > "${WORKDIR}/large_out.bin"

if ! cmp -s "${WORKDIR}/large_in.bin" "${WORKDIR}/large_out.bin"; then
    echo "ERROR: Large 64KB pipeline stream mismatch"
    exit 1
fi
echo "TEST: 64KB binary stream pipeline: Success"

echo "=== 5. Oversized Input Pipeline Rejection (> 64 KB) ==="
if head -c 65537 /dev/zero | "${ENCRYPT_BIN}" -k "${WORKDIR}/tpm_pub.pem" -p "pipe/toobig" -m 0600 >/dev/null 2>&1; then
    echo "ERROR: cred-encrypt accepted input exceeding maximum allowed size"
    exit 1
fi
echo "TEST: Oversized input rejection in stream: Success"

echo "=== 6. Truncated Stream Rejection ==="
if echo -n "secret-trunc" | "${ENCRYPT_BIN}" -k "${WORKDIR}/tpm_pub.pem" -p "pipe/trunc" -m 0600 | head -c 40 | \
   "${DECRYPT_BIN}" -c 0x81010002 -p "pipe/trunc" -m 0600 -k "${WORKDIR}/tpm_pub.pem" -T "$TCTI_ARG" >/dev/null 2>&1; then
    echo "ERROR: cred-decrypt accepted truncated stream"
    exit 1
fi
echo "TEST: Truncated stream rejection: Success"

echo "=== 7. Writable Mode Rejection ==="
if echo -n "test" | "${ENCRYPT_BIN}" -k "${WORKDIR}/tpm_pub.pem" -p "pipe/writable" -m 0666 >/dev/null 2>&1; then
    echo "ERROR: cred-encrypt accepted world-writable mode 0666"
    exit 1
fi
if echo -n "test" | "${ENCRYPT_BIN}" -k "${WORKDIR}/tpm_pub.pem" -p "pipe/writable" -m 0664 >/dev/null 2>&1; then
    echo "ERROR: cred-encrypt accepted group-writable mode 0664"
    exit 1
fi
if echo -n "test" | "${ENCRYPT_BIN}" -k "${WORKDIR}/tpm_pub.pem" -p "pipe/writable" -m 0777 >/dev/null 2>&1; then
    echo "ERROR: cred-encrypt accepted world-writable mode 0777"
    exit 1
fi
echo "TEST: Insecure writable mode rejection: Success"

echo "ALL PIPELINE TESTS PASSED."
