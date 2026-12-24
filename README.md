# Audit

**A read-only security and privacy audit for Linux.**

Audit checks your system, explains what may need attention, and suggests what you can do. It never changes your settings or connects to the internet.

[![CodeQL](https://github.com/OpenDuck-Research/Audit/actions/workflows/github-code-scanning/codeql/badge.svg)](https://github.com/OpenDuck-Research/Audit/actions/workflows/github-code-scanning/codeql)
[![Dependabot](https://github.com/OpenDuck-Research/Audit/actions/workflows/dependabot/dependabot-updates/badge.svg)](https://github.com/OpenDuck-Research/Audit/actions/workflows/dependabot/dependabot-updates)
[![Rust](https://github.com/OpenDuck-Research/Audit/actions/workflows/Rust.yml/badge.svg)](https://github.com/OpenDuck-Research/Audit/actions/workflows/Rust.yml)

![Audit screenshot](Screenshot.png)

- **100 checks** across system security, privacy, accounts, network, and updates
- **0–100 score**; critical issues cap the score at 40
- **Risk acknowledgements** are remembered
- Runs as a normal user—no root, telemetry, or network access
- Never reads passwords, keys, or secrets

## Install

[View all releases](https://github.com/OpenDuck-Research/Audit/releases/latest)

Download the package **and its matching SHA-256 file**. Keep both files in the same folder.

### Debian / Ubuntu

[`.deb` package](https://github.com/OpenDuck-Research/Audit/releases/download/v1.0.0/audit_2.2.1_amd64.deb) ·
[SHA-256 file](https://github.com/OpenDuck-Research/Audit/releases/download/v1.0.0/audit_2.2.1_amd64.deb.sha256)

Verify it. Continue only if the result says `OK`:

```bash
sha256sum -c audit_2.2.1_amd64.deb.sha256
sudo apt install ./audit_2.2.1_amd64.deb
```

### Fedora

[`.rpm` package](https://github.com/OpenDuck-Research/Audit/releases/download/v1.0.0/audit-2.2.1-1.x86_64.rpm) ·
[SHA-256 file](https://github.com/OpenDuck-Research/Audit/releases/download/v1.0.0/audit-2.2.1-1.x86_64.rpm.sha256)

Verify it. Continue only if the result says `OK`:

```bash
sha256sum -c audit-2.2.1-1.x86_64.rpm.sha256
sudo dnf install ./audit-2.2.1-1.x86_64.rpm
```

## Build from source

Supported on Fedora and Debian or Ubuntu with libadwaita 1.5 or newer (Ubuntu 24.04+).

```bash
# Fedora
sudo dnf install gcc pkgconf-pkg-config glib2-devel gtk4-devel libadwaita-devel

# Debian / Ubuntu
sudo apt install build-essential pkg-config libglib2.0-dev libgtk-4-dev libadwaita-1-dev
```

Install Rust with [rustup](https://rustup.rs). The required version is set in `rust-toolchain.toml`.

Run as your normal user, **not** with `sudo`:

```bash
cargo run --release --locked -p audit-gui
./install.sh
```

Remove the app-menu entry with `./install.sh --remove`.

## Development


The core checks are in `crates/audit-core`; the desktop app is in `crates/audit-gui`.

See [docs/development.md](docs/development.md) for details.
