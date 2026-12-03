# cred-fuse Testing Guide

This document details the testing architecture, suites, and procedures for `cred-fuse`.

The test harness is organized into three distinct tiers:
1. **Mock Unit & CTest Suite**: Quick, unprivileged functional testing using `swtpm` or test stubs.
2. **Containerized E2E Suite (Docker + swtpm + systemd)**: Full package, systemd, and DAC isolation testing mimicking GitHub Actions CI.
3. **Live Hardware E2E Suite**: Zero-footprint testing on a live host or VM with a physical or hypervisor-provided TPM 2.0.

---

## 1. Test Suite Architecture

```
┌────────────────────────────────────────────────────────────────────────┐
│                        cred-fuse Test Strategy                         │
├───────────────────────┬────────────────────────┬───────────────────────┤
│ Tier 1: Mock / CTest  │ Tier 2: CI Container   │ Tier 3: Live Host     │
├───────────────────────┼────────────────────────┼───────────────────────┤
│ • Insecure test build │ • Full RPM build       │ • Production binaries │
│ • Privilege checks off│ • Real systemd in cont.│ • Real TPM 2.0 NVRAM  │
│ • Local socket swtpm  │ • Host vtpm proxy dev  │ • Existing system acct│
│ • Fast developer loop │ • Multi-user creation  │ • Zero host footprint │
│ • CTest / Valgrind    │ • Automated in CI      │ • Manual hardware test│
└───────────────────────┴────────────────────────┴───────────────────────┘
```

---

## 2. Tier 1: Mock & CTest Suite (Fast Developer Loop)

Built with `-DCRED_FUSE_INSECURE_TEST_BUILD=ON`, which relaxes root and DAC checks to allow running unit tests as an unprivileged user inside a user development session.

### Dependencies
```bash
# Debian / Ubuntu
sudo apt-get install cmake build-essential pkg-config libfuse3-dev libssl-dev \
                     libtss2-dev libaudit-dev libseccomp-dev tpm2-tools swtpm valgrind attr

# openSUSE / SLES
sudo zypper in cmake gcc pkg-config fuse3-devel libopenssl-devel \
               tpm2-0-tss-devel audit-devel libseccomp-devel tpm2.0-tools swtpm attr
```

### Build and Run
```bash
mkdir -p build && cd build
cmake -DCRED_FUSE_INSECURE_TEST_BUILD=ON ..
make -j$(nproc)
ctest --output-on-failure
```

---

## 3. Tier 2: Containerized E2E Suite (Virtual TPM & Containerized systemd)

### The Challenge
Testing `cred-fuse` end-to-end requires:
- An active Linux kernel TPM character device (`/dev/tpmrm0`).
- True multi-user privilege boundaries (system daemon UID < 1000 vs. regular user UID >= 1000).
- Systemd integration (`examples/credentials.mount`).
- Audit netlink events and POSIX capability drops.

Standard Docker containers lack access to hardware TPMs and cannot load TPM kernel modules.

### The Solution
The CI harness (`tests/e2e/Dockerfile.ci` and `.github/workflows/ci.yml`) uses the **`tpm_vtpm_proxy`** kernel driver on the host system to expose an emulated TPM device into an openSUSE container running systemd:

```
[Host System]
  1. modprobe tpm_vtpm_proxy
  2. swtpm chardev -d --vtpm-proxy --tpmstate dir=/tmp/tpmstate --tpm2
     │
     └── Generates kernel device: /dev/tpmrm0
           │
           ▼ Passed via -v /dev:/dev --privileged
[Docker Container (openSUSE with systemd /sbin/init)]
  3. Builds RPM package via rpmspec
  4. Runs tests/e2e/run.sh --distro rpm --fixtures direct,systemd
     ├── Provisions isolated test TPM handle (0x81010002)
     ├── Creates temporary daemon user & regular user
     ├── Mounts via mount.cred-fuse and systemd mount unit
     └── Executes all 10 E2E integration test cases
```

### Reproducing the CI Suite Locally

To run the exact same E2E container suite that runs in GitHub Actions:

```bash
# 1. On your host (requires root to spawn swtpm with vtpm proxy):
sudo modprobe fuse
sudo modprobe tpm_vtpm_proxy || sudo apt-get install -y linux-modules-extra-$(uname -r)

mkdir -p /tmp/tpmstate
sudo swtpm chardev \
  -d \
  --vtpm-proxy \
  --tpmstate dir=/tmp/tpmstate \
  --tpm2 \
  --pid file=/tmp/swtpm.pid

# Wait for kernel device creation
until [ -c /dev/tpmrm0 ]; do sleep 0.5; done
sudo chmod 0666 /dev/tpm* /dev/tpmrm* /dev/fuse

# 2. Build CI container image
docker build -t cred-fuse-ci:latest -f tests/e2e/Dockerfile.ci .

# 3. Spawn systemd container with host devices
docker run -d --name cred-fuse-systemd \
  --privileged \
  --cgroupns=host \
  -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  -v /dev:/dev \
  -v "$(pwd)":/src \
  -w /src \
  cred-fuse-ci:latest \
  /sbin/init

# 4. Run the RPM end-to-end suite
docker exec cred-fuse-systemd ./tests/e2e/run.sh --distro rpm --fixtures direct,systemd

# 5. Clean up
docker stop -t 2 cred-fuse-systemd && docker rm -f cred-fuse-systemd
sudo kill $(cat /tmp/swtpm.pid) && rm -rf /tmp/tpmstate /tmp/swtpm.pid
```

---

## 4. Tier 3: Live Hardware E2E Suite

When validating on real server hardware or a staging VM with a physical/vTPM 2.0 chip, the harness operates in **zero-footprint live mode**.

### Safety Invariants in Live Mode
- **No package mutation**: No RPMs are installed or uninstalled.
- **No user mutation**: No accounts or groups are created or deleted.
- **No TPM NVRAM mutation**: The persistent TPM key handle is **never** cleared, created, or evicted; the harness reads the existing public key exported on disk.
- **Systemd protection**: Only the isolated `direct` mount fixture is permitted (`systemd` fixture is blocked to avoid altering host systemd unit state).

### Running a Live E2E Test

Prerequisites:
1. Ensure a persistent ECC TPM 2.0 key is provisioned and exported (e.g. via `sudo cred-decrypt --setup -o /etc/cred-fuse/tpm_pubkey.pem`).
2. Identify an existing system service/daemon user account with UID < 1000 (e.g. `daemon`, `nobody`, or a dedicated service account).
3. Identify an existing regular user account with UID >= 1000 (e.g. your active non-root login user).

Execute the full build and live test suite:

```bash
# 1. Build release binaries in a dedicated scratch directory
(rm -rf build-live && mkdir build-live && cd build-live && cmake .. && make -j$(nproc))

# 2. Execute the test suite against the host TPM
sudo ./tests/e2e/run.sh \
  --bin-dir ./build-live \
  --daemon-user <daemon_user> \
  --regular-user <regular_user> \
  --tpm-pubkey /etc/cred-fuse/tpm_pubkey.pem
```

Example invocation using standard accounts (`daemon` UID < 1000, current user UID >= 1000):
```bash
sudo ./tests/e2e/run.sh \
  --bin-dir ./build-live \
  --daemon-user daemon \
  --regular-user "$USER" \
  --tpm-pubkey /etc/cred-fuse/tpm_pubkey.pem
```

### Useful CLI Options for `run.sh`

| Option | Description |
| :--- | :--- |
| `--bin-dir <path>` | Prepend directory containing built binaries (`mount.cred-fuse`, `cred-encrypt`, `cred-decrypt`) to `PATH`. |
| `--daemon-user <user>` | Existing user with UID < 1000 (verifies system service read access). |
| `--regular-user <user>`| Existing user with UID >= 1000 (verifies non-system user lockout). |
| `--tpm-pubkey <path>` | Path to the host's exported PEM public key. |
| `--tpm-handle <hex>` | NVRAM persistent handle (default: `0x81010002`). |
| `--tpm-dev <device>` | Path to TPM resource manager (default: auto-detected `/dev/tpmrm*`). |
| `--no-cleanup` | Leaves temporary mount directories in `/tmp` for manual inspection. |

---

## 5. E2E Test Cases Overview

The integration suite runs 10 exhaustive security and functional test cases in order:

1. **`01_valid_decryption.sh`**: Verifies that standard credentials decrypt cleanly with matching plaintext hashes across small and large (>4KB) files.
2. **`02_system_user_access.sh`**: Verifies that system daemons (`--daemon-user`, UID < 1000) can open and read credentials according to standard DAC permissions.
3. **`03_nonsystem_user_lockout.sh`**: Verifies that non-system users (`--regular-user`, UID >= 1000) are denied access (`-EACCES`) even if file DAC permissions are world-readable.
4. **`04_dac_permissions.sh`**: Verifies standard POSIX permission checks (e.g., mode 0400 denies access to other system UIDs, while root or matching UID can read).
5. **`05_multi_tenant.sh`**: Tests concurrent open sessions across different system UIDs, ensuring per-UID quota counters isolate tenants.
6. **`06_permissions_hardening.sh`**: Verifies mount options: read-only filesystem (`ro`), `nosuid`, `nodev`, and `noexec` execution blocking.
7. **`07_tamper_and_binding.sh`**: Validates cryptographic binding: renaming a file, moving to another directory, or changing octal permissions in the backing store breaks AAD verification and returns `-EACCES`.
8. **`08_file_size_boundaries.sh`**: Verifies zero-byte files, maximum allowed file sizes (`max_file_size`), and exact `stat()` size derivations.
9. **`09_dynamic_files_and_readdir.sh`**: Adds files dynamically to the backing store while mounted; verifies immediate discovery in `readdir` and readability without daemon restart.
10. **`10_inode_eviction.sh`**: Creates thousands of credential files to test kernel inode eviction, lookup performance, and memory stability under stress.
