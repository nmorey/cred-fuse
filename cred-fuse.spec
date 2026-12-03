#
# spec file for package cred-fuse
#
# Copyright (c) 2026 SUSE LLC
#
# All modifications and additions to the file contributed by third parties
# remain the property of their copyright owners, unless otherwise agreed
# upon. The license for this file, and modifications and additions to the
# file, is the same license as for the pristine package itself (unless the
# license for the pristine package is not an Open Source License, in which
# case the license is the MIT License). An "Open Source License" is a
# license that conforms to the Open Source Definition (Version 1.9)
# published by the Open Source Initiative.

# Please submit bugfixes or comments via https://bugs.opensuse.org/
#

%{!?git_ver: %define git_ver %{nil}}
Name:           cred-fuse
Version:        3.0
Release:        0
Summary:        FUSE driver and CLI tools for TPM-encrypted credentials
License:        GPL-2.0-only
Group:          System/Filesystems
URL:            https://github.com/nmorey/cred-fuse
Source0:        %{name}-%{version}%{?git_ver}.tar.gz
BuildRequires:  cmake
BuildRequires:  gcc
BuildRequires:  pkgconfig
BuildRequires:  systemd-rpm-macros
BuildRequires:  pkgconfig(fuse3)
BuildRequires:  libopenssl-devel
BuildRequires:  pkgconfig(tss2-esys)
BuildRequires:  pkgconfig(tss2-mu)
BuildRequires:  pkgconfig(tss2-rc)
BuildRequires:  pkgconfig(tss2-tctildr)
BuildRequires:  audit-devel
BuildRequires:  pkgconfig(libseccomp)
Requires:       fuse3
Requires:       libtss2-tcti-device0
# Selftests requirements
BuildRequires:  tpm2.0-tools
BuildRequires:  libtss2-tcti-swtpm0
BuildRequires:  swtpm

%description
cred-fuse is a read-only FUSE filesystem and accompanying CLI toolset
(cred-encrypt, cred-decrypt) that dynamically decrypts and exposes
TPM-bound hybrid envelope (CRED_ENV v3: ECC-ECDH-NIST-P256 + HKDF-SHA256 +
AES-256-KW + AES-256-GCM) credentials from an encrypted backing store while enforcing
POSIX DAC access controls and cryptographic metadata binding.

%prep
%setup -q -n  %{name}-%{version}%{?git_ver}

%build
%cmake
%cmake_build

%install
%cmake_install
install -D -m 0644 cred-fuse-sysusers.conf %{buildroot}%{_sysusersdir}/cred-fuse.conf

%post
%sysusers_create %{_sysusersdir}/cred-fuse.conf

%check
mkdir build-test
cd build-test
cmake  -DCRED_FUSE_INSECURE_TEST_BUILD=1 ..
%make_build
ctest --output-on-failure .

%files
%license LICENSE
%doc README.md examples/credentials.mount
%{_sbindir}/mount.cred-fuse
%{_bindir}/cred-encrypt
%{_bindir}/cred-decrypt
%{_sysusersdir}/cred-fuse.conf
%{_mandir}/man8/mount.cred-fuse.8*
%{_mandir}/man1/cred-encrypt.1*
%{_mandir}/man1/cred-decrypt.1*

%changelog
