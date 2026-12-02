#!/bin/bash
# Direct Mount Fixture: invokes /usr/sbin/mount.cred-fuse directly

fixture_is_supported() {
    command -v mount.cred-fuse >/dev/null 2>&1
}

fixture_mount() {
    local source_dir="$1"
    local mount_dir="$2"
    local pubkey="$3"
    local tpm_dev="$4"
    local tpm_handle="${5:-${TPM_HANDLE:-0x81010002}}"

    local repo_root="${REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
    local template_file="${repo_root}/examples/credentials.mount"
    local mount_opts="ro,default_permissions,allow_other,tpm_handle=${tpm_handle},tpm_pubkey=${pubkey},tcti=device:${tpm_dev}"

    if [ -f "$template_file" ]; then
        local raw_opts
        raw_opts=$(grep '^Options=' "$template_file" | head -n1 | cut -d= -f2-)
        if [ -n "$raw_opts" ]; then
            mount_opts=$(echo "$raw_opts" | sed \
                -e "s|tpm_handle=[^,]*|tpm_handle=${tpm_handle}|" \
                -e "s|tpm_pubkey=[^,]*|tpm_pubkey=${pubkey}|" \
                -e "s|tcti=device:[^,]*|tcti=device:${tpm_dev}|")
        fi
    fi

    echo "--- [Fixture: direct] Mounting $source_dir -> $mount_dir ---"
    mount.cred-fuse "$source_dir" "$mount_dir" -o "$mount_opts"

    for i in {1..20}; do
        if mountpoint -q "$mount_dir"; then
            echo "Direct mount ready."
            return 0
        fi
        sleep 0.2
    done

    echo "Error: Direct mount failed to become ready at $mount_dir" >&2
    return 1
}

fixture_umount() {
    local mount_dir="$1"
    echo "--- [Fixture: direct] Unmounting $mount_dir ---"
    if mountpoint -q "$mount_dir" 2>/dev/null; then
        umount "$mount_dir" 2>/dev/null || umount -f "$mount_dir" 2>/dev/null || true
    fi
}
