# Contributing

Audit is a read-only Rust application for auditing Linux system configuration. Contributions should keep changes small enough to review and test.

## Before you start

- follow the [Code of Conduct](CODE_OF_CONDUCT.md)
- check open issues and pull requests before starting duplicate work
- open an issue for a new check, architecture change, or behavior change
- use the GitHub issue or pull request forms where provided

Do not include private keys, credentials, password hashes, personal files, or sensitive system output in issues or patches.

## Development setup

Audit supports Fedora and Debian or Ubuntu with libadwaita 1.5 or newer.

Install the native GTK development packages, install Rust from [rustup](https://rustup.rs), and keep the workspace's pinned toolchain:

```sh
# Fedora
sudo dnf install gcc pkgconf-pkg-config glib2-devel gtk4-devel libadwaita-devel

# Debian / Ubuntu
sudo apt install build-essential pkg-config libglib2.0-dev libgtk-4-dev libadwaita-1-dev

cargo run --release --locked -p audit-gui
```

Never run Audit with `sudo` or as root. The GUI rejects root execution.

The workspace has two crates:

- `audit-core`: system checks, filesystem reads, reporting, sandboxing, and saved state parsing
- `audit-gui`: GTK/libadwaita interface and the only file-writing code

Build and development details are in [docs/development.md](docs/development.md).

## Making changes

Create a branch from `main`, make focused changes, and keep generated files out of the commit.

Before a pull request, run:

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

For the full repository check, including dependency bans and security advisories:

```sh
./check.sh
```

`check.sh` requires `cargo-deny`:

```sh
cargo install --locked cargo-deny@0.22.3
```

CI builds and tests the Rust workspace on Linux. GTK dependencies are required for GUI builds.

## Adding a system check

Put the check in the appropriate `audit-core/src/*.rs` module. Each check must:

- read through `safefs::Fs`
- return a result through `evaluate`, `evaluate_dir`, or `evaluate_stat`
- produce Pass, Warning, Fail, or Couldn't check only from evidence actually read
- provide a stable rule ID, severity, title, and actionable remediation
- avoid reading data outside the documented source path
- test pass, fail, and unreadable or missing cases

Update the relevant count and any check table in documentation. Keep check names and IDs stable once released.

Do not add shell execution, network access, writes, process environment reads, home-directory scans, or secret file reads to the scan path.

## UI changes

System text must be rendered as plain text. Do not enable markup for titles or findings because source-system values may contain markup-like characters.

Keep GUI changes in `audit-gui` unless the behavior belongs in the platform-independent core crate. The GUI must remain usable when an individual check cannot run or read its source.

## Dependency updates

Workspace dependencies are pinned exactly. Update one dependency at a time:

1. change the exact version in `Cargo.toml`
2. run `cargo update -p PACKAGE`
3. inspect `Cargo.lock` and dependency changes
4. run `./check.sh`

Do not add a networking, TLS, or unknown-registry dependency. `deny.toml` defines the existing dependency policy.

## Pull requests

A pull request should include:

- a concise summary of the behavior change
- any affected rule ID or user-visible finding
- test coverage and commands run
- a security or privacy impact statement for scan or filesystem changes

Keep unrelated formatting and refactoring out of the PR. For user-visible changes, update the README or development documentation as needed.

All Rust changes must pass formatting, Clippy, tests, and the repository dependency policy.
