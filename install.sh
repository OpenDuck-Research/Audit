#!/bin/sh
# Installs Audit for the current user only. Never needs root.
# From a source folder it builds first; from a release folder it installs the binary shipped in it.
set -eu
[ "$(id -u)" -ne 0 ] || { echo "Run as your normal user, not root." >&2; exit 1; }
cd "$(dirname "$0")"
data="${XDG_DATA_HOME:-$HOME/.local/share}"
bin="$HOME/.local/bin/audit"
case "$bin$data" in *[!A-Za-z0-9._/@+-]*) echo "Unsupported characters in your home path." >&2; exit 1 ;; esac
desktop="$data/applications/local.Audit.desktop"
icon="$data/icons/hicolor/scalable/apps/local.Audit.svg"
case "${1:-}" in
    --remove) rm -f "$bin" "$desktop" "$icon"; echo "Removed. Saved choices stay in ~/.local/state/audit."; exit 0 ;;
    "") ;;
    *) echo "Usage: $0 [--remove]" >&2; exit 2 ;;
esac
if [ -x ./audit ]; then
    src=./audit
else
    command -v cargo >/dev/null || { echo "Install Rust first: https://rustup.rs" >&2; exit 1; }
    cargo build --release --locked -p audit-gui
    src=target/release/audit
fi
install -Dm755 "$src" "$bin"
install -Dm644 data/local.Audit.svg "$icon"
install -d "$data/applications"
while IFS= read -r line; do
    case "$line" in
        Exec=*) printf 'Exec="%s"\n' "$bin" ;;
        *) printf '%s\n' "$line" ;;
    esac
done < data/local.Audit.desktop > "$desktop"
echo "Installed. Open Audit from your app menu."
