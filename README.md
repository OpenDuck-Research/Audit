# Audit

[![CodeQL](https://github.com/OpenDuck-Research/Audit/actions/workflows/github-code-scanning/codeql/badge.svg)](https://github.com/OpenDuck-Research/Audit/actions/workflows/github-code-scanning/codeql)
[![Dependabot](https://github.com/OpenDuck-Research/Audit/actions/workflows/dependabot/dependabot-updates/badge.svg)](https://github.com/OpenDuck-Research/Audit/actions/workflows/dependabot/dependabot-updates)
[![Rust](https://github.com/OpenDuck-Research/Audit/actions/workflows/Rust.yml/badge.svg)](https://github.com/OpenDuck-Research/Audit/actions/workflows/Rust.yml)

A read-only security and privacy audit for Linux. Audit checks your system settings, explains what may be weak and why, and suggests what you can do. It does not change your system or use the internet.

- 100 checks covering the kernel, disk encryption, files, network, firewall, accounts, camera and microphone, privacy, app permissions, and updates
- A score from 0 to 100; critical issues cap the score at 40
- Risk acknowledgements are remembered
- Runs as your normal user—no root, telemetry, or network access
- Never reads passwords, keys, or secrets

![Audit screenshot](Screenshot.png)

## Download and install

[View all releases](https://github.com/OpenDuck-Research/Audit/releases/latest)

### Debian / Ubuntu

[Download the `.deb` package](https://github.com/OpenDuck-Research/Audit/releases/download/v1.0.0/audit_2.2.1_amd64.deb), then run:

```bash
sudo apt install ./audit_2.2.1_amd64.deb
```

### Fedora

[Download the `.rpm` package](https://github.com/OpenDuck-Research/Audit/releases/download/v1.0.0/audit-2.2.1-1.x86_64.rpm), then run:

```bash
sudo dnf install ./audit-2.2.1-1.x86_64.rpm
```

## Build from source

Supported on Fedora and Debian or Ubuntu with libadwaita 1.5 or newer (Ubuntu 24.04+).

Install the build dependencies:

```bash
# Fedora
sudo dnf install gcc pkgconf-pkg-config glib2-devel gtk4-devel libadwaita-devel

# Debian / Ubuntu
sudo apt install build-essential pkg-config libglib2.0-dev libgtk-4-dev libadwaita-1-dev
```

Install Rust with [rustup](https://rustup.rs). The required Rust version is set in `rust-toolchain.toml`.

Run these commands as your normal user, **not** with `sudo`:

```bash
cargo run --release --locked -p audit-gui
./install.sh
```

To remove the app-menu entry, run `./install.sh --remove`.

## Development

```bash
./check.sh          # formatting, linting, tests, and dependency checks
./tools/verify.sh   # trace the scan; requires strace
./tools/release.sh  # build a hardened release in dist/
```

Install `cargo-deny` once before running `check.sh`:

```bash
cargo install --locked cargo-deny@0.22.3
```

The core checks are in `crates/audit-core` and do not require GTK. The desktop app is in `crates/audit-gui`.

See [docs/development.md](docs/development.md) for details on the checks and release builds.
