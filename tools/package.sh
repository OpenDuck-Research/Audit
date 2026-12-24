#!/bin/sh
# Builds hardened RPM and DEB packages with the repository's existing release flags.
set -eu
tool_root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)

mode=${1:-all}
case "$mode" in
    rpm|deb|all) ;;
    *) echo "Usage: $0 [rpm|deb|all] [source-dir]" >&2; exit 2 ;;
esac
source_arg=${2:-$tool_root}
src=$(CDPATH= cd -- "$source_arg" 2>/dev/null && pwd) || {
    echo "Source directory does not exist: $source_arg" >&2
    exit 1
}
cd "$src"
for file in Cargo.toml Cargo.lock audit-gui/Cargo.toml audit-core/Cargo.toml \
    data/local.Audit.desktop data/local.Audit.svg LICENSE; do
    test -f "$file" || {
        echo "Source directory is missing required file: $file" >&2
        exit 1
    }
done

for tool in cargo readelf install sed grep; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "Missing required packaging tool: $tool" >&2
        exit 1
    }
done
case "$mode" in
    rpm|all) package_tools="rpmbuild rpm sha256sum" ;;
    deb) package_tools="dpkg-deb dpkg sha256sum" ;;
esac
for tool in $package_tools; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "Missing required packaging tool: $tool" >&2
        exit 1
    }
done

version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
case "$version" in
    ''|*[!0-9.]*|.*|*..*|*.) echo "Invalid workspace version: $version" >&2; exit 1 ;;
esac

export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(stat -c %Y Cargo.lock)}"
export RUSTFLAGS="--remap-path-prefix=$src=. --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
cargo build --release --locked -p audit-gui

bin=target/release/audit
readelf -h "$bin" | grep -q 'Type:.*DYN' || { echo "not position independent" >&2; exit 1; }
readelf -lW "$bin" | grep -q GNU_RELRO || { echo "no RELRO" >&2; exit 1; }
readelf -dW "$bin" | grep -qE 'BIND_NOW|FLAGS.*NOW' || { echo "no BIND_NOW" >&2; exit 1; }
readelf -lW "$bin" | grep GNU_STACK | grep -qv RWE || { echo "executable stack" >&2; exit 1; }

out="$tool_root/dist/packages"
mkdir -p "$out"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

if [ "$mode" = rpm ] || [ "$mode" = all ]; then
    rpm_top="$tmp/rpmbuild"
    mkdir -p "$rpm_top/BUILD" "$rpm_top/BUILDROOT" "$rpm_top/RPMS" \
        "$rpm_top/SOURCES" "$rpm_top/SPECS" "$rpm_top/SRPMS"
    install -m 0755 "$bin" "$rpm_top/SOURCES/audit"
    install -m 0644 data/local.Audit.desktop "$rpm_top/SOURCES/local.Audit.desktop"
    install -m 0644 data/local.Audit.svg "$rpm_top/SOURCES/local.Audit.svg"
    install -m 0644 LICENSE "$rpm_top/SOURCES/LICENSE"
    install -m 0644 "$tool_root/packaging/rpm/audit.spec" "$rpm_top/SPECS/audit.spec"
    rpmbuild -bb \
        --define "_topdir $rpm_top" \
        --define "app_version $version" \
        --define "_rpmdir $tmp/rpm-output" \
        "$rpm_top/SPECS/audit.spec"
    rpm_file=$(find "$tmp/rpm-output" -type f -name "audit-$version-*.rpm" -print -quit)
    test -n "$rpm_file" && test -f "$rpm_file"
    rpm -qpl "$rpm_file" | grep -Fxq /usr/bin/audit
    rpm -qpl "$rpm_file" | grep -Fxq /usr/share/applications/local.Audit.desktop
    rpm -qpl "$rpm_file" | grep -Fxq /usr/share/icons/hicolor/scalable/apps/local.Audit.svg
    rpm -qp --requires "$rpm_file" | grep -Eq '^libadwaita\(.*\) >= 1\.5$|^libadwaita >= 1\.5$'
    rpm_name=$(basename "$rpm_file")
    install -m 0644 "$rpm_file" "$out/$rpm_name"
    (cd "$out" && sha256sum "$rpm_name" > "$rpm_name.sha256")
    printf 'Built and checked RPM:\n%s\n' "$out/$rpm_name"
fi

if [ "$mode" = deb ] || [ "$mode" = all ]; then
    deb_root="$tmp/deb-root"
    deb_arch=$(dpkg --print-architecture)
    install -Dpm0755 "$bin" "$deb_root/usr/bin/audit"
    install -Dpm0644 data/local.Audit.desktop "$deb_root/usr/share/applications/local.Audit.desktop"
    sed -i 's|^Exec="@BIN@"$|Exec=/usr/bin/audit|' "$deb_root/usr/share/applications/local.Audit.desktop"
    install -Dpm0644 data/local.Audit.svg "$deb_root/usr/share/icons/hicolor/scalable/apps/local.Audit.svg"
    install -Dpm0644 LICENSE "$deb_root/usr/share/doc/audit/copyright"
    install -d "$deb_root/DEBIAN"
    cat > "$deb_root/DEBIAN/control" <<EOF
Package: audit
Version: $version
Architecture: $deb_arch
Maintainer: OpenDuck-Research
Depends: libc6, libgtk-4-1, libadwaita-1-0 (>= 1.5)
Description: Read-only security and privacy audit
 Audit checks Linux security and privacy settings. It runs as a normal user,
 does not change system settings, and does not use the network.
EOF
    deb_file="$out/audit_${version}_${deb_arch}.deb"
    dpkg-deb --build --root-owner-group "$deb_root" "$deb_file"
    dpkg-deb --contents "$deb_file" | grep -Fq './usr/bin/audit'
    dpkg-deb --contents "$deb_file" | grep -Fq './usr/share/applications/local.Audit.desktop'
    dpkg-deb --contents "$deb_file" | grep -Fq './usr/share/icons/hicolor/scalable/apps/local.Audit.svg'
    dpkg-deb --field "$deb_file" Depends | grep -Fq 'libadwaita-1-0 (>= 1.5)'
    (cd "$out" && sha256sum "$(basename "$deb_file")" > "$(basename "$deb_file").sha256")
    printf 'Built and checked DEB:\n%s\n' "$deb_file"
fi
