#!/bin/bash
# Systemd Mount Fixture: mounts via systemd .mount unit with full sandboxing

fixture_is_supported() {
    if [ ! -d /run/systemd/system ]; then
        return 1
    fi
    if ! command -v systemctl >/dev/null 2>&1; then
        return 1
    fi
    local state
    state=$(systemctl is-system-running 2>/dev/null || true)
    case "$state" in
        running|degraded|starting|initializing)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

_systemd_unit_name() {
    local mount_dir="$1"
    if command -v systemd-escape >/dev/null 2>&1; then
        systemd-escape --path --suffix=mount "$mount_dir"
    else
        # Fallback manual escaping
        local clean="${mount_dir#/}"
        clean="${clean%/}"
        echo "${clean//\//-}.mount"
    fi
}

fixture_mount() {
    local source_dir="$1"
    local mount_dir="$2"
    local pubkey="$3"
    local tpm_dev="$4"
    local tpm_handle="${5:-${TPM_HANDLE:-0x81010002}}"

    local unit_name
    unit_name=$(_systemd_unit_name "$mount_dir")
    local unit_path="/etc/systemd/system/${unit_name}"

    echo "--- [Fixture: systemd] Mounting $source_dir -> $mount_dir via $unit_name ---"

    # Ensure device node permissions are clean
    chown root:tss "$tpm_dev" /dev/fuse 2>/dev/null || true
    chmod 0666 "$tpm_dev" /dev/fuse 2>/dev/null || true

    local repo_root="${REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
    local template_file="${repo_root}/examples/credentials.mount"
    if [ ! -f "$template_file" ]; then
        echo "Error: Template unit not found at $template_file" >&2
        return 1
    fi

    local dev_name
    dev_name=$(basename "$tpm_dev")
    local dev_unit="dev-${dev_name}.device"

    # Instantiate the systemd unit from the reference template
    sed \
        -e "s|^What=.*|What=${source_dir}|" \
        -e "s|^Where=.*|Where=${mount_dir}|" \
        -e "s|tpm_handle=[^,]*|tpm_handle=${tpm_handle}|" \
        -e "s|tpm_pubkey=[^,]*|tpm_pubkey=${pubkey}|" \
        -e "s|tcti=device:[^,]*|tcti=device:${tpm_dev}|" \
        -e "s|DeviceAllow=/dev/tpmrm[0-9]*|DeviceAllow=${tpm_dev}|" \
        -e "s|dev-tpmrm0\.device|${dev_unit}|g" \
        "$template_file" > "$unit_path"

    systemctl daemon-reload

    if ! systemctl start "$unit_name"; then
        echo "Error: systemctl start $unit_name failed!" >&2
        systemctl status "$unit_name" --no-pager || true
        journalctl -u "$unit_name" --no-pager -n 20 || true
        return 1
    fi

    for i in {1..20}; do
        if mountpoint -q "$mount_dir"; then
            echo "Systemd mount $unit_name ready."
            return 0
        fi
        sleep 0.2
    done

    echo "Error: Mountpoint $mount_dir not active after starting $unit_name" >&2
    systemctl status "$unit_name" --no-pager || true
    return 1
}

fixture_umount() {
    local mount_dir="$1"
    local unit_name
    unit_name=$(_systemd_unit_name "$mount_dir")
    local unit_path="/etc/systemd/system/${unit_name}"

    echo "--- [Fixture: systemd] Stopping $unit_name ---"
    if [ -d /run/systemd/system ]; then
        systemctl stop "$unit_name" 2>/dev/null || true
        rm -f "$unit_path"
        systemctl daemon-reload 2>/dev/null || true
    fi

    if mountpoint -q "$mount_dir" 2>/dev/null; then
        umount "$mount_dir" 2>/dev/null || umount -f "$mount_dir" 2>/dev/null || true
    fi
}
