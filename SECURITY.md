# Security

Audit is a read-only Linux security and privacy scanner. It does not modify the system or send data.

## Reporting a vulnerability

Use GitHub private vulnerability reporting for this repository. Do not open a public issue or share exploit details before a fix is available.

If private reporting is unavailable, open a GitHub issue only to request a private contact method. Do not include credentials, system data, crash dumps, or a working exploit.

Please include:

- affected component and version or commit
- distribution and kernel version
- minimal reproduction steps
- observed impact
- relevant logs or screenshots with sensitive paths and account names removed

## Security model

Audit does not run as root and refuses to scan if it detects root.

The scan is designed to be read-only:

- Landlock blocks writes, network access, and process execution where supported
- filesystem reads are bounded and reject symlinks outside the selected root
- the app does not read passwords, private keys, `/home`, other users’ files, process environments, or command lines
- there is no telemetry or network API
- the only file written is `~/.local/state/audit/state` (or `XDG_STATE_HOME`), containing rule IDs and status letters

GTK and Mesa may create their own caches outside the scan sandbox. If kernel protections are unavailable or partial, the app reports the limitation. A root process can alter or spoof values shown to the scanner.

## Supply chain and build safety

Dependencies are pinned in the workspace manifests and `Cargo.lock`. `./check.sh` runs formatting, Clippy, tests, and `cargo-deny`.

## Out of scope

- intentionally unsafe or unsupported system configuration
- root or kernel compromise
- third-party GTK, Mesa, Flatpak, kernel, distribution, or package-manager behavior
- social engineering or unrelated OS attacks
- denial-of-service findings requiring a malicious privileged local account
