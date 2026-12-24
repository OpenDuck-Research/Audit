Name: audit
Version: %{app_version}
Release: 1%{?dist}
Summary: Read-only security and privacy audit
License: MIT
URL: https://github.com/OpenDuck-Research/Audit
Source0: audit
Source1: local.Audit.desktop
Source2: local.Audit.svg
Source3: LICENSE
Requires: gtk4
Requires: libadwaita >= 1.5

%description
Audit checks Linux security and privacy settings. It runs as a normal user,
does not change system settings, and does not use the network.

%prep

%build

%install
install -Dpm0755 %{SOURCE0} %{buildroot}%{_bindir}/audit
install -Dpm0644 %{SOURCE1} %{buildroot}%{_datadir}/applications/local.Audit.desktop
sed -i 's|^Exec="@BIN@"$|Exec=/usr/bin/audit|' %{buildroot}%{_datadir}/applications/local.Audit.desktop
install -Dpm0644 %{SOURCE2} %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/local.Audit.svg
install -Dpm0644 %{SOURCE3} %{buildroot}%{_datadir}/licenses/audit/LICENSE

%files
%{_bindir}/audit
%{_datadir}/applications/local.Audit.desktop
%{_datadir}/icons/hicolor/scalable/apps/local.Audit.svg
%{_datadir}/licenses/audit/LICENSE
