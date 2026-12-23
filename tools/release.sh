#!/bin/sh
# Builds a hardened, reproducible native release in dist/.
set -eu
cd "$(dirname "$0")/.."
./check.sh
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
name="audit-$version-linux-$(uname -m)"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(stat -c %Y Cargo.lock)}"
export RUSTFLAGS="--remap-path-prefix=$PWD=. --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
cargo build --release --locked -p audit-gui
bin=target/release/audit
# The binary itself must carry the hardening.
readelf -h "$bin" | grep -q 'Type:.*DYN' || { echo "not position independent" >&2; exit 1; }
readelf -lW "$bin" | grep -q GNU_RELRO || { echo "no RELRO" >&2; exit 1; }
readelf -dW "$bin" | grep -qE 'BIND_NOW|FLAGS.*NOW' || { echo "no BIND_NOW" >&2; exit 1; }
readelf -lW "$bin" | grep GNU_STACK | grep -qv RWE || { echo "executable stack" >&2; exit 1; }
rm -rf "dist/$name"
mkdir -p "dist/$name"
cp "$bin" install.sh README.md CHANGELOG.md LICENSE "dist/$name/"
cp -r data docs "dist/$name/"
(cd dist && tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner -cf - "$name" \
    | gzip -n > "$name.tar.gz" && sha256sum "$name.tar.gz" > SHA256SUMS)
echo "Built dist/$name.tar.gz"
cat dist/SHA256SUMS
