# Security

Audit is a read-only Linux security and privacy scanner. It is designed to inspect system configuration without modifying the system or transmitting data.

## Reporting a vulnerability

Report vulnerabilities privately through GitHub's **Private vulnerability reporting** for this repository. Do not open a public issue or disclose details before a fix is available.

If private reporting is unavailable, open a GitHub issue only to ask for a private contact method. Do not include credentials, system data, crash dumps, or a working exploit in the issue.

Please include:

- the affected component and version or commit
- distribution and kernel version
- a minimal reproduction
- the observed impact
- relevant logs or screenshots with sensitive paths and account names removed

The maintainer will acknowledge the report, assess severity and impact, prepare a fix, and publish a security advisory when the fix is available. Timelines vary by severity and available maintainer capacity.

## Supported versions

Only the latest release and the `main` branch are supported. Security fixes are provided in new releases; older releases may require an upgrade.

## Security model

Audit does not run as root and does not change system configuration. The GUI refuses to scan if it detects that it is running as root.

The scan is intended to be read-only:

- the scan thread uses Landlock where supported, allowing file and directory reads but denying writes, network access, and process execution
- filesystem reads use a bounded, regular-file-only helper that rejects symlinks outside the selected root
- the application never reads passwords, private keys, `/home`, other users' files, process environments, or command lines
- the application has no telemetry or network API
- the only file Audit writes is `~/.local/state/audit/state` (or the corresponding `XDG_STATE_HOME` location), containing rule IDs and status letters

The state file is stored with owner-only directory and file permissions. GTK and Mesa may create their own caches outside the scan sandbox.

Landlock availability depends on the Linux kernel. If enforced protections are unavailable or only partial, the application reports the applicable scan limitation. A process with root access can alter or spoof the values presented to the scanner.

## Supply chain and build safety

Dependencies use exact versions in workspace manifests and the locked dependency graph in `Cargo.lock`. `./check.sh` runs formatting, Clippy, tests, and `cargo-deny` advisory, ban, and source checks.

Release builds use locked dependencies and hardened ELF settings. Audit does not establish that a system is secure merely because of a high score: it reports local configuration snapshots and may return `Couldn't check` when evidence is missing or unreadable.

## Out of scope

The following are outside the vulnerability boundary unless they expose an application-level security flaw:

- intentionally unsafe or unsupported system configuration
- root or kernel compromise that can alter the evidence Audit reads
- third-party GTK, Mesa, Flatpak, kernel, distribution, or package-manager behavior
- social engineering or operating-system attacks unrelated to this application
- denial-of-service findings that require a malicious local account with already-privileged filesystem access
