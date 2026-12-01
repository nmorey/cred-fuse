#!/bin/bash
set -euo pipefail

echo "=== cred-fuse RPM & Mounted FS Integration Test ==="

# 1. Check root privileges
if [ "$(id -u)" -ne 0 ]; then
    echo "Error: test_rpm_e2e.sh must be run as root." >&2
    exit 1
fi

# 2. Locate TPM device
TPM_DEV=""
for dev in /dev/tpmrm[0-9]*; do
    if [ -c "$dev" ]; then
        TPM_DEV="$dev"
        break
    fi
done

if [ -z "$TPM_DEV" ]; then
    echo "Error: No in-kernel TPM resource manager device (/dev/tpmrm*) found." >&2
    echo "Ensure tpm_vtpm_proxy or physical TPM is active and device node is accessible." >&2
    exit 1
fi

echo "Using TPM device: $TPM_DEV"

# 3. Check /dev/fuse
if [ ! -c /dev/fuse ]; then
    echo "Error: /dev/fuse not found. Ensure fuse kernel module is loaded." >&2
    exit 1
fi

# Ensure permissive mode for testing device access across dropped privileges
chmod 666 "$TPM_DEV" /dev/fuse || true

# 4. Determine package and git versioning
SPEC_FILE="cred-fuse.spec"
if [ ! -f "$SPEC_FILE" ]; then
    echo "Error: $SPEC_FILE not found in $(pwd)." >&2
    exit 1
fi

# Mark repository as safe for git if running under container root
git config --global --add safe.directory "$(pwd)" || true

SPEC_VER=$(grep '^Version:' "$SPEC_FILE" | awk '{print $2}')
DESC=$(git describe --tags --always | sed -e 's/^v//' -e 's/-/./g')

if [ "$DESC" = "$SPEC_VER" ]; then
    GIT_VER=""
elif [[ "$DESC" == "$SPEC_VER"* ]]; then
    GIT_VER="${DESC#$SPEC_VER}"
else
    GIT_VER=".git.${DESC}"
fi
FULL_VER="${SPEC_VER}${GIT_VER}"

echo "Spec version: $SPEC_VER"
echo "Git describe: $DESC"
echo "Computed git_ver: '${GIT_VER}'"
echo "Tarball version: $FULL_VER"

# 5. Prepare RPM build environment
TOPDIR=$(rpm --eval '%{_topdir}')
mkdir -p "${TOPDIR}/SOURCES" "${TOPDIR}/SPECS" "${TOPDIR}/BUILD" "${TOPDIR}/RPMS" "${TOPDIR}/SRPMS"

TARBALL="${TOPDIR}/SOURCES/cred-fuse-${FULL_VER}.tar.gz"
echo "Generating tarball: $TARBALL"
git archive --format=tar.gz --prefix="cred-fuse-${FULL_VER}/" HEAD -o "$TARBALL"

cp "$SPEC_FILE" "${TOPDIR}/SPECS/"

# 6. Install Build Dependencies (if not already satisfied)
echo "Checking build dependencies..."
if command -v zypper >/dev/null 2>&1; then
    MISSING_PKGS=()
    for pkg in rpm-build rpmlint git-core util-linux tar shadow systemd $(rpmspec -q --buildrequires "${TOPDIR}/SPECS/${SPEC_FILE}"); do
        if ! rpm -q --whatprovides "$pkg" >/dev/null 2>&1; then
            MISSING_PKGS+=("$pkg")
        fi
    done
    if [ ${#MISSING_PKGS[@]} -gt 0 ]; then
        echo "Installing missing dependencies: ${MISSING_PKGS[*]}..."
        zypper --non-interactive in -y --no-recommends "${MISSING_PKGS[@]}"
    else
        echo "All build dependencies are already satisfied in container image."
    fi
fi

# 7. Build RPM
echo "Building RPM package..."
RPMBUILD_ARGS=(--define "_topdir ${TOPDIR}")
if [ -n "$GIT_VER" ]; then
    RPMBUILD_ARGS+=(--define "git_ver ${GIT_VER}")
fi

rpmbuild -ba --nocheck "${TOPDIR}/SPECS/${SPEC_FILE}" "${RPMBUILD_ARGS[@]}"

# 8. Lint generated packages
echo "Running rpmlint..."
rpmlint "${TOPDIR}/RPMS"/*/*.rpm || true

# 9. Install the newly built RPM
echo "Installing cred-fuse RPM..."
zypper --non-interactive in -y --allow-unsigned-rpm "${TOPDIR}/RPMS"/*/*.rpm

# 10. Verify installation and user provisioning
echo "Verifying installation..."
which mount.cred-fuse
which cred-encrypt
which cred-decrypt

# Ensure cred-fuse user and group exist (via systemd-sysusers if not executed automatically)
if ! id cred-fuse >/dev/null 2>&1; then
    if [ -f /usr/lib/sysusers.d/cred-fuse.conf ] && command -v systemd-sysusers >/dev/null 2>&1; then
        systemd-sysusers /usr/lib/sysusers.d/cred-fuse.conf || true
    fi
fi
id cred-fuse

# 11. End-to-end Mounted FS Test Setup
TEST_DIR=$(mktemp -d -t cred-fuse-rpm-test-XXXXXX)
SOURCE_DIR="${TEST_DIR}/source"
MOUNT_DIR="${TEST_DIR}/credentials"
PUBKEY_FILE="${TEST_DIR}/tpm_pub.pem"
PRIMARY_CTX="${TEST_DIR}/primary.ctx"
PLAIN_FILE="${TEST_DIR}/secret.plain"

cleanup() {
    echo "Cleaning up RPM integration test environment..."
    if mountpoint -q "$MOUNT_DIR" 2>/dev/null; then
        umount -f "$MOUNT_DIR" 2>/dev/null || true
    fi
    tpm2_evictcontrol -C o -c 0x81010002 -T "device:${TPM_DEV}" 2>/dev/null || true
    rm -rf "$TEST_DIR"
}
trap cleanup EXIT

chmod 0755 "$TEST_DIR"
mkdir -p "$SOURCE_DIR" "$MOUNT_DIR"
chown root:root "$TEST_DIR" "$SOURCE_DIR" "$MOUNT_DIR"
chmod 0755 "$TEST_DIR" "$SOURCE_DIR" "$MOUNT_DIR"

# Provision TPM ECC primary key at handle 0x81010002
echo "Provisioning TPM primary key..."
tpm2_startup -c -T "device:${TPM_DEV}" || true
# Clear handle if previously left allocated
tpm2_evictcontrol -C o -c 0x81010002 -T "device:${TPM_DEV}" 2>/dev/null || true

tpm2_createprimary -Q -C o -G ecc256 \
    -a 'decrypt|fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda' \
    -c "$PRIMARY_CTX" -T "device:${TPM_DEV}"
tpm2_evictcontrol -C o -c "$PRIMARY_CTX" 0x81010002 -T "device:${TPM_DEV}"
tpm2_readpublic -Q -c 0x81010002 -f pem -o "$PUBKEY_FILE" -T "device:${TPM_DEV}"
chown root:root "$PUBKEY_FILE"
chmod 0644 "$PUBKEY_FILE"

# Create encrypted credential using installed cred-encrypt
SECRET_DATA="test-rpm-secret-payload-$RANDOM"
echo -n "$SECRET_DATA" > "$PLAIN_FILE"
cred-encrypt -k "$PUBKEY_FILE" -p "mycred.txt" -m 0644 -i "$PLAIN_FILE" -o "${SOURCE_DIR}/mycred.txt"
chown root:root "${SOURCE_DIR}/mycred.txt"
chmod 0644 "${SOURCE_DIR}/mycred.txt"

# 12. Mount via installed production mount.cred-fuse
echo "Mounting cred-fuse..."
mount.cred-fuse "$SOURCE_DIR" "$MOUNT_DIR" \
    -o "ro,default_permissions,allow_other,tpm_handle=0x81010002,tpm_pubkey=${PUBKEY_FILE},tcti=device:${TPM_DEV}"

sleep 1

if ! mountpoint -q "$MOUNT_DIR"; then
    echo "Error: Mount failed! mountpoint $MOUNT_DIR is not mounted." >&2
    exit 1
fi
echo "Filesystem successfully mounted."

# 13. Verify Decryption & POSIX DAC Access Controls
# Create dedicated system daemon user (UID < 1000)
if ! id testdaemon >/dev/null 2>&1; then
    useradd -r -s /bin/sh testdaemon || true
fi

# A. System user (UID < 1000) access test
echo "Testing read access as system user (testdaemon, UID < 1000)..."
DECRYPTED_SECRET=$(su -s /bin/sh testdaemon -c "cat '${MOUNT_DIR}/mycred.txt'")
if [ "$DECRYPTED_SECRET" != "$SECRET_DATA" ]; then
    echo "Error: Decrypted secret mismatch for system user! Expected '$SECRET_DATA', got '$DECRYPTED_SECRET'" >&2
    exit 1
fi
echo "System user read access: PASS"

# B. Non-system user (UID >= 1000) lockout test
if ! id testuser >/dev/null 2>&1; then
    useradd -u 1500 -s /bin/sh testuser || true
fi

echo "Testing access denial for non-system user (testuser, UID >= 1000)..."
if su -s /bin/sh testuser -c "cat '${MOUNT_DIR}/mycred.txt'" 2>/dev/null; then
    echo "Error: Security policy failure! Non-system user (UID >= 1000) was able to read credentials." >&2
    exit 1
fi
echo "Non-system user access denial: PASS"

# 14. Unmount and verify clean shutdown
echo "Unmounting $MOUNT_DIR..."
umount "$MOUNT_DIR"

if mountpoint -q "$MOUNT_DIR"; then
    echo "Error: Filesystem failed to unmount." >&2
    exit 1
fi
echo "Unmount: PASS"

echo "=== All RPM build & mounted FS integration tests PASSED! ==="
