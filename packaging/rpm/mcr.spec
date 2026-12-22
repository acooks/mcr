# The release profile strips the binaries, so there is no debug information
# to put in a debuginfo package.
%global debug_package %{nil}

Name:           mcr
Version:        0.1.0
Release:        1%{?dist}
Summary:        Userspace multicast relay daemon

License:        Apache-2.0 OR MIT
URL:            https://github.com/acooks/mcr
Source0:        %{name}-%{version}.tar.gz
Source1:        mcrd.sysusers

# The highest rust-version in Cargo.lock. Cargo gets the crates from the
# network: build.sh does not make an offline source package.
BuildRequires:  rust >= 1.88
BuildRequires:  cargo
BuildRequires:  gcc
BuildRequires:  systemd-rpm-macros

Requires:       systemd
Requires(pre):  shadow-utils

%description
MCR relays multicast packets between network interfaces. It captures them
on AF_PACKET sockets, before the kernel's reverse path check, and republishes
or forwards them on other interfaces.

%prep
%autosetup

%build
cargo build --release --locked --bins

%install
# Binaries
install -Dm755 target/release/mcrd %{buildroot}%{_bindir}/mcrd
install -Dm755 target/release/mcrctl %{buildroot}%{_bindir}/mcrctl
install -Dm755 target/release/mcrgen %{buildroot}%{_bindir}/mcrgen

# Systemd
install -Dm644 packaging/systemd/mcrd.service %{buildroot}%{_unitdir}/mcrd.service
install -Dm644 packaging/systemd/mcrd.sysusers %{buildroot}%{_sysusersdir}/mcrd.conf
install -Dm644 packaging/systemd/mcrd.tmpfiles %{buildroot}%{_tmpfilesdir}/mcrd.conf

# The service does not start without this file. It has examples in comments
# and no active rule.
install -Dm644 examples/config.json5 %{buildroot}%{_sysconfdir}/mcr/rules.json5

%pre
%sysusers_create_compat %{SOURCE1}

%post
%systemd_post mcrd.service

%preun
%systemd_preun mcrd.service

%postun
%systemd_postun_with_restart mcrd.service

%files
%license LICENSE-APACHE LICENSE-MIT
%doc README.md
%{_bindir}/mcrd
%{_bindir}/mcrctl
%{_bindir}/mcrgen
%{_unitdir}/mcrd.service
%{_sysusersdir}/mcrd.conf
%{_tmpfilesdir}/mcrd.conf
%dir %{_sysconfdir}/mcr
%config(noreplace) %{_sysconfdir}/mcr/rules.json5

%changelog
* Tue Dec 22 2026 MCR maintainers <https://github.com/acooks/mcr> - 0.1.0-1
- Initial package
