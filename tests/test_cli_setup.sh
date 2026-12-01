#!/bin/bash
set -e

SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "${SOURCE_DIR}/tests/common.sh"

FUSE_EXE="$1"
BINARY_DIR="$2"
load_context "$BINARY_DIR"

DECRYPT_BIN="${BINARY_DIR}/cred-decrypt"
ENCRYPT_BIN="${BINARY_DIR}/cred-encrypt"

echo "=== 1. CLI Argument Validation ==="
# Missing -o
if "$DECRYPT_BIN" --setup -T "$TCTI_ARG" >/dev/null 2>&1; then
    echo "FAIL: --setup without -o should have failed" >&2
    exit 1
fi

# Mixing --setup with --inspect
if "$DECRYPT_BIN" --setup -I -o "${WORKDIR}/tmp.pem" -T "$TCTI_ARG" >/dev/null 2>&1; then
    echo "FAIL: --setup with -I should have failed" >&2
    exit 1
fi

# Mixing --setup with decryption args (-p, -m)
if "$DECRYPT_BIN" --setup -o "${WORKDIR}/tmp.pem" -p "test" -m 0600 -T "$TCTI_ARG" >/dev/null 2>&1; then
    echo "FAIL: --setup with -p/-m should have failed" >&2
    exit 1
fi

# Invalid handle
if "$DECRYPT_BIN" --setup -o "${WORKDIR}/tmp.pem" -c 0x12345678 -T "$TCTI_ARG" >/dev/null 2>&1; then
    echo "FAIL: --setup with invalid handle should have failed" >&2
    exit 1
fi

echo "=== 2. Setup on unallocated handle (0x81010020) ==="
HANDLE="0x81010020"
PUB_OUT="${WORKDIR}/setup_test_pub.pem"
rm -f "$PUB_OUT"

"$DECRYPT_BIN" --setup -c "$HANDLE" -T "$TCTI_ARG" -o "$PUB_OUT"
if [ ! -f "$PUB_OUT" ]; then
    echo "FAIL: $PUB_OUT was not created" >&2
    exit 1
fi

# Verify permissions are 0644 (or 644)
PERMS=$(stat -c "%a" "$PUB_OUT")
if [ "$PERMS" != "644" ]; then
    echo "FAIL: Unexpected permissions on $PUB_OUT: $PERMS (expected 644)" >&2
    exit 1
fi

# Verify OpenSSL can parse it as NIST P-256 ECC public key
openssl pkey -pubin -in "$PUB_OUT" -text -noout >/dev/null

echo "=== 3. End-to-end Encrypt & Decrypt using newly provisioned key ==="
SECRET_IN="${WORKDIR}/setup_secret.txt"
ENC_OUT="${WORKDIR}/setup_secret.cred"
DEC_OUT="${WORKDIR}/setup_decrypted.txt"
echo "TopSecretHardwareData12345" > "$SECRET_IN"

"$ENCRYPT_BIN" -k "$PUB_OUT" -p "setup/test.txt" -m 0600 -i "$SECRET_IN" -o "$ENC_OUT"
"$DECRYPT_BIN" -c "$HANDLE" -k "$PUB_OUT" -p "setup/test.txt" -m 0600 -T "$TCTI_ARG" -i "$ENC_OUT" -o "$DEC_OUT"

if ! cmp -s "$SECRET_IN" "$DEC_OUT"; then
    echo "FAIL: Decrypted content does not match original secret!" >&2
    exit 1
fi

echo "=== 4. Idempotency (State A) ==="
# Running setup again with same handle and existing matching output file
OUTPUT=$("$DECRYPT_BIN" --setup -c "$HANDLE" -T "$TCTI_ARG" -o "$PUB_OUT")
echo "$OUTPUT" | grep -q "already provisioned and public key matches"

echo "=== 5. Public Key Recovery / Export (State A to new file) ==="
RECOVERED_PUB="${WORKDIR}/setup_recovered.pem"
rm -f "$RECOVERED_PUB"
"$DECRYPT_BIN" --setup -c "$HANDLE" -T "$TCTI_ARG" -o "$RECOVERED_PUB"
if ! cmp -s "$PUB_OUT" "$RECOVERED_PUB"; then
    echo "FAIL: Recovered public key does not match original!" >&2
    exit 1
fi

echo "=== 6. Destination File Conflict Safety (existing differing file) ==="
CONFLICT_PUB="${WORKDIR}/setup_conflict.pem"
echo "NOT_A_MATCHING_KEY" > "$CONFLICT_PUB"
if "$DECRYPT_BIN" --setup -c "$HANDLE" -T "$TCTI_ARG" -o "$CONFLICT_PUB" 2>/dev/null; then
    echo "FAIL: --setup should fail when destination file exists and differs" >&2
    exit 1
fi
# Content of CONFLICT_PUB must remain unmodified
if [ "$(cat "$CONFLICT_PUB")" != "NOT_A_MATCHING_KEY" ]; then
    echo "FAIL: Differing file was modified!" >&2
    exit 1
fi

echo "=== 7. Empty Handle Pre-flight Check (refuse if destination exists) ==="
EMPTY_HANDLE="0x81010021"
EXISTING_FILE="${WORKDIR}/setup_existing.pem"
echo "EXISTING_DATA" > "$EXISTING_FILE"
if "$DECRYPT_BIN" --setup -c "$EMPTY_HANDLE" -T "$TCTI_ARG" -o "$EXISTING_FILE" 2>/dev/null; then
    echo "FAIL: --setup should fail if destination file already exists before provisioning" >&2
    exit 1
fi
# Verify EMPTY_HANDLE was NOT allocated
if tpm2_readpublic -c "$EMPTY_HANDLE" -T "$TCTI_ARG" >/dev/null 2>&1; then
    echo "FAIL: Handle was allocated despite pre-flight check failure!" >&2
    exit 1
fi

echo "=== 8. Incompatible Object Collision & Non-Eviction Safety (State B) ==="
RSA_HANDLE="0x81010022"
RSA_CTX="${WORKDIR}/rsa_primary.ctx"
tpm2_createprimary -Q -C o -G rsa2048 -c "$RSA_CTX" -T "$TCTI_ARG"
tpm2_evictcontrol -Q -C o -c "$RSA_CTX" "$RSA_HANDLE" -T "$TCTI_ARG"
rm -f "$RSA_CTX"

RSA_OUT="${WORKDIR}/rsa_setup_pub.pem"
STDERR_FILE="${WORKDIR}/rsa_setup.err"
if "$DECRYPT_BIN" --setup -c "$RSA_HANDLE" -T "$TCTI_ARG" -o "$RSA_OUT" 2>"$STDERR_FILE"; then
    echo "FAIL: --setup should fail when handle is occupied by RSA key" >&2
    exit 1
fi

grep -q "already occupied by an incompatible object" "$STDERR_FILE"
grep -q "tpm2_evictcontrol -C o -c ${RSA_HANDLE}" "$STDERR_FILE"

# Verify RSA key was NOT evicted
tpm2_readpublic -c "$RSA_HANDLE" -T "$TCTI_ARG" >/dev/null 2>&1 || {
    echo "FAIL: Incompatible handle was evicted!" >&2
    exit 1
}

# Clean up RSA handle for cleanliness
tpm2_evictcontrol -Q -C o -c "$RSA_HANDLE" "$RSA_HANDLE" -T "$TCTI_ARG" >/dev/null 2>&1 || true

echo "All --setup tests passed successfully!"
