#!/bin/bash
# RPM Distro Adapter for cred-fuse E2E test harness

distro_detect() {
    if command -v zypper >/dev/null 2>&1 || [ -f /etc/zypp/zypp.conf ]; then
        return 0
    fi
    if [ -f /etc/os-release ] && grep -qiE "suse|opensuse|fedora|rhel|centos|rocky|alma" /etc/os-release; then
        return 0
    fi
    return 1
}

distro_setup() {
    local src_dir="$1"
    echo "=== [Distro: RPM] Setup (Packaging, Users, TPM Key) ==="

    TPM_HANDLE="${TPM_HANDLE:-0x81010002}"

    # 1. NVRAM safety guard: abort immediately if handle is already occupied!
    if tpm2_getcap handles-persistent -T "device:${TPM_DEV}" 2>/dev/null | grep -qi "$TPM_HANDLE"; then
        echo "Error: [Distro: RPM] Persistent handle $TPM_HANDLE already exists on TPM ($TPM_DEV)!" >&2
        echo "Aborting immediately to prevent destroying existing keys." >&2
        return 1
    fi

    # 2. Package build & install
    local spec_file="${src_dir}/cred-fuse.spec"
    if [ ! -f "$spec_file" ]; then
        echo "Error: $spec_file not found." >&2
        return 1
    fi

    # Mark repository as safe for git when running as container root
    git config --global --add safe.directory "$src_dir" 2>/dev/null || true

    local spec_ver
    spec_ver=$(grep '^Version:' "$spec_file" | awk '{print $2}')
    local desc
    desc=$(git -C "$src_dir" describe --tags --always 2>/dev/null | sed -e 's/^v//' -e 's/-/./g')

    local git_ver=""
    if [ "$desc" = "$spec_ver" ]; then
        git_ver=""
    elif [[ "$desc" == "$spec_ver"* ]]; then
        git_ver="${desc#$spec_ver}"
    else
        git_ver=".git.${desc}"
    fi
    local full_ver="${spec_ver}${git_ver}"

    echo "Spec Version: $spec_ver"
    echo "Git Describe: $desc"
    echo "Computed git_ver: '${git_ver}'"
    echo "Full Package Version: $full_ver"

    local topdir
    topdir=$(rpm --eval '%{_topdir}')
    mkdir -p "${topdir}/SOURCES" "${topdir}/SPECS" "${topdir}/BUILD" "${topdir}/RPMS" "${topdir}/SRPMS"

    local tarball="${topdir}/SOURCES/cred-fuse-${full_ver}.tar.gz"
    echo "Creating archive: $tarball"
    git -C "$src_dir" archive --format=tar.gz --prefix="cred-fuse-${full_ver}/" HEAD -o "$tarball"
    cp "$spec_file" "${topdir}/SPECS/"

    # Check and install build requirements
    if command -v zypper >/dev/null 2>&1; then
        local missing_pkgs=()
        for pkg in rpm-build rpmlint git-core util-linux tar shadow systemd udev openssl $(rpmspec -q --buildrequires "${topdir}/SPECS/cred-fuse.spec"); do
            if ! rpm -q --whatprovides "$pkg" >/dev/null 2>&1; then
                missing_pkgs+=("$pkg")
            fi
        done
        if [ ${#missing_pkgs[@]} -gt 0 ]; then
            echo "Installing missing build dependencies: ${missing_pkgs[*]}..."
            zypper --non-interactive in -y --no-recommends "${missing_pkgs[@]}"
        fi
    fi

    # Build RPM
    local rpmbuild_args=(--define "_topdir ${topdir}")
    if [ -n "$git_ver" ]; then
        rpmbuild_args+=(--define "git_ver ${git_ver}")
    fi

    echo "Running rpmbuild..."
    rpmbuild -ba --nocheck "${topdir}/SPECS/cred-fuse.spec" "${rpmbuild_args[@]}"

    # Lint
    rpmlint "${topdir}/RPMS"/*/*.rpm || true

    # Install
    echo "Installing built RPM..."
    zypper --non-interactive in -y --allow-unsigned-rpm "${topdir}/RPMS"/*/*.rpm

    # Ensure systemd-sysusers has created the user and group
    if ! id cred-fuse >/dev/null 2>&1; then
        if [ -f /usr/lib/sysusers.d/cred-fuse.conf ] && command -v systemd-sysusers >/dev/null 2>&1; then
            systemd-sysusers /usr/lib/sysusers.d/cred-fuse.conf || true
        fi
    fi
    id cred-fuse

    which mount.cred-fuse cred-encrypt cred-decrypt >/dev/null
    echo "RPM installation verified."

    # 3. Provision test users
    TEST_DAEMON_USER="testdaemon"
    TEST_REGULAR_USER="testuser"

    if ! id "$TEST_DAEMON_USER" >/dev/null 2>&1; then
        useradd -r -s /bin/sh "$TEST_DAEMON_USER"
    fi

    if ! id "$TEST_REGULAR_USER" >/dev/null 2>&1; then
        useradd -u 1500 -s /bin/sh "$TEST_REGULAR_USER"
    fi

    # 4. Provision persistent TPM primary key
    PUBKEY_FILE="${TEST_BASE_DIR}/tpm_pub.pem"
    echo "Provisioning persistent TPM key via cred-decrypt --setup..."
    tpm2_startup -c -T "device:${TPM_DEV}" 2>/dev/null || true
    cred-decrypt --setup -c "$TPM_HANDLE" -T "device:${TPM_DEV}" -o "$PUBKEY_FILE"
    chown root:root "$PUBKEY_FILE"
    chmod 0644 "$PUBKEY_FILE"

    return 0
}

distro_cleanup() {
    echo "=== [Distro: RPM] Teardown & Cleanup ==="

    # Evict persistent TPM key
    if [ -n "${TPM_DEV:-}" ] && [ -n "${TPM_HANDLE:-}" ]; then
        tpm2_evictcontrol -C o -c "$TPM_HANDLE" -T "device:${TPM_DEV}" 2>/dev/null || true
    fi

    # Remove test users
    userdel -f testdaemon 2>/dev/null || true
    userdel -f testuser 2>/dev/null || true

    # Remove RPM package
    if command -v zypper >/dev/null 2>&1; then
        zypper --non-interactive rm -y cred-fuse cred-fuse-debuginfo cred-fuse-debugsource 2>/dev/null || true
    fi
}
