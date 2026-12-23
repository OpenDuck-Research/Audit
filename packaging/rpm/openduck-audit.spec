Name:           openduck-audit
Version:        2.2.1
Release:        1%{?dist}
Summary:        Read-only Linux security and privacy audit
License:        MIT
Source0:        audit-%{version}-linux-%{_arch}.tar.gz

Requires:       gtk4 >= 4.10
Requires:       libadwaita >= 1.5

%description
Audit reads Linux security and privacy settings as the normal user. It is
read-only, does not use the network, and does not require root to run.

%prep
%setup -q -n audit-%{version}-linux-%{_arch}

%build

%install
rm -rf %{buildroot}
install -Dpm0755 audit %{buildroot}%{_bindir}/audit
install -Dpm0644 data/local.Audit.desktop \
    %{buildroot}%{_datadir}/applications/local.Audit.desktop
sed -i 's|^Exec="@BIN@"$|Exec=/usr/bin/audit|' \
    %{buildroot}%{_datadir}/applications/local.Audit.desktop
install -Dpm0644 data/local.Audit.svg \
    %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/local.Audit.svg
install -Dpm0644 LICENSE \
    %{buildroot}%{_licensedir}/%{name}/LICENSE

%files
%license %{_licensedir}/%{name}/LICENSE
%doc README.md CHANGELOG.md docs/*
%{_bindir}/audit
%{_datadir}/applications/local.Audit.desktop
%{_datadir}/icons/hicolor/scalable/apps/local.Audit.svg
