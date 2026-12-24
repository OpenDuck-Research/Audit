# Audit : developer and security documentation

Audit is a read-only security and privacy audit for Linux, written in Rust with a GTK4/libadwaita window. It reads system settings, reports what is weak, and says what you can do about it. It changes nothing.



| Property | Enforced by | Verified by |
|---|---|---|
| The scan only reads | Common write calls fail lint; the scan runs on its own thread under a Landlock rule that allows only reading files and directories | `tools/verify.sh` traces the scan; `tests/sandbox.rs` shows a locked thread cannot write |
| One file is written | Only `crates/audit-gui/src/store.rs` may write: accepted risks and last statuses, mode 0600, in `~/.local/state/audit`, from the main thread | `saved.rs` tests; stored lines are checked against known rule IDs on load |
| No network | Network types and crates are banned; Landlock blocks TCP for the scan thread | `tools/verify.sh` traces for sockets; a trace of the window showed no internet sockets |
| No root | The window refuses to scan when started as root | Code review of `running_as_root` |
| No tracking | No telemetry code; printing fails lint; the saved file holds rule IDs and status letters, never system text | Code review; dependency list |
|  score | The overview shows the score both with and without accepted risks | `crates/audit-gui/src/main.rs` |
| Supply chain | Exact versions, `Cargo.lock` hashes, `cargo deny` | `./check.sh` |

Limits: GTK and Mesa write their own caches (for example `~/.cache/mesa_shader_cache`) outside the scan thread. Landlock needs Linux 5.13 or newer, with TCP rules from 6.7; the window says what the kernel enforces. Audit is not an antivirus, and an attacker with root can fake what it reads.

## 2. What Audit reads and saves

Audit reads kernel and system settings under `/proc/sys`, `/proc/cmdline`, `/sys`, `/etc`, `/usr/share/distro-info`, package-database timestamps, the mount table, the swap list, sound-card status and system-wide Flatpak metadata (only to judge other apps' permissions).

It never reads the contents of `/etc/shadow` (mode and owner only), anything under `/home`, other users' files, process lists, command lines or environments. Finding text can show account names (from `/etc/passwd`), app names and open port numbers; it stays in the window.

It saves one file, `~/.local/state/audit/state`: the rule IDs you accepted and each rule's last status letter (P, W, F or U). That is how it shows what you accepted and what changed since the last scan.

## 3. How detections are made

Each check is a `Rule` (ID, severity, title, advice) with one source path and a small function that judges the value read. A result is **Pass**, **Warning**, **Fail** or **Couldn't check**. The only way to build a result is through `evaluate`, `evaluate_dir` or `evaluate_stat` in `report.rs`, so a check can pass only on a value it actually read. A missing, unreadable, oversized or malformed source gives **Couldn't check**.

All reads go through `safefs.rs`: regular files only, non-blocking open, 1 MiB limit, UTF-8 only, and symlinks resolved inside the chosen root.

Detection families:

- **Kernel settings:** compare a number in `/proc/sys` with the strict target (for example `kernel/kptr_restrict >= 2`).
- **Owner and mode:** `stat` a system file and compare mode bits and owner (for example `/etc/shadow` at most 0640, owned by root).
- **Config parsing:** SSH options (first value wins; `Match` blocks are noted; only the stock `sshd_config.d` include is followed), `UMASK`, `os-release`, GDM auto-login.
- **Directory listings:** enabled services, camera and capture devices, IOMMU, Flatpak apps.
- **Storage walk:** map the mount source to a block device, then follow `dm` slaves looking for a LUKS or plain dm-crypt layer. dm-verity and dm-integrity do not count.
- **Redirect settings:** checked on every network interface, because the kernel combines `all` with each interface.
- **Flatpak permissions:** app metadata merged with the global and per-app overrides in `/var/lib/flatpak/overrides`.
- **Dates:** days since the last package-database change; support end from `SUPPORT_END` (Fedora) or the distro-info tables (Debian, Ubuntu).

**Score.** Low checks weigh 1, Medium 3, High 6; a Pass earns full weight, a Warning half, a Fail none. Couldn't-check items are left out. Any failed High check is shown as Critical and caps the score at 40. Ranks: under 50 At risk, 50 to 74 Needs work, 75 to 89 Good, 90 and up Strong. If fewer than 60% of checks ran, the window says the score is a rough guide. Accepting a risk removes it from the score and the cap. The choice is saved and can be undone.

The baseline is strict. Some fixes cost convenience; each finding's advice says so.

## 5. Checks

| Category | Checks |
|---|---|
| Accounts | 4 |
| App permissions | 3 |
| Camera and microphone | 3 |
| Device integrity | 4 |
| Disk encryption | 3 |
| Files | 30 |
| Firewall | 2 |
| Kernel | 23 |
| Network | 22 |
| Privacy | 3 |
| Updates | 3 |


| ID | Severity | Check | Source read |
|---|---|---|---|
| KRN-01 | High | Address space randomisation | `/proc/sys/kernel/randomize_va_space` |
| KRN-02 | Medium | Kernel addresses hidden | `/proc/sys/kernel/kptr_restrict` |
| KRN-03 | Medium | Kernel log restricted | `/proc/sys/kernel/dmesg_restrict` |
| KRN-04 | Medium | Process tracing restricted | `/proc/sys/kernel/yama/ptrace_scope` |
| KRN-05 | High | BPF limited to root | `/proc/sys/kernel/unprivileged_bpf_disabled` |
| KRN-06 | Medium | Kernel replacement blocked | `/proc/sys/kernel/kexec_load_disabled` |
| KRN-07 | Low | Magic SysRq keys off | `/proc/sys/kernel/sysrq` |
| KRN-08 | Medium | Performance events restricted | `/proc/sys/kernel/perf_event_paranoid` |
| KRN-16 | Medium | Low memory addresses protected | `/proc/sys/vm/mmap_min_addr` |
| KRN-17 | Low | Terminal drivers not auto-loaded | `/proc/sys/dev/tty/ldisc_autoload` |
| KRN-18 | Low | Userfaultfd limited to root | `/proc/sys/vm/unprivileged_userfaultfd` |
| KRN-19 | Low | io_uring restricted | `/proc/sys/kernel/io_uring_disabled` |
| KRN-21 | Low | Ctrl-Alt-Del does not reboot | `/proc/sys/kernel/ctrl-alt-del` |
| KRN-22 | Low | BPF statistics off | `/proc/sys/kernel/bpf_stats_enabled` |
| KRN-11 | Medium | Only signed modules load | `/sys/module/module/parameters/sig_enforce` |
| KRN-12 | Medium | Kernel lockdown | `/sys/kernel/security/lockdown` |
| KRN-13 | Low | Kernel not tainted | `/proc/sys/kernel/tainted` |
| KRN-14 | High | Mandatory access control | `/sys/kernel/security/lsm` |
| KRN-20 | High | No protections switched off at boot | `/proc/cmdline` |
| KRN-23 | Medium | IOMMU not switched off at boot | `/proc/cmdline` |
| KRN-24 | High | Boot does not skip the login | `/proc/cmdline` |
| KRN-25 | High | Access control not switched off at boot | `/proc/cmdline` |
| KRN-15 | High | CPU flaws mitigated | `/sys/devices/system/cpu/vulnerabilities` |
| DEV-01 | High | Secure Boot | `/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c` |
| DEV-02 | High | TPM 2.0 | `/sys/class/tpm/tpm0/tpm_version_major` |
| DEV-03 | High | IOMMU against DMA attacks | `/sys/class/iommu` |
| DEV-04 | Medium | No FireWire (DMA) driver loaded | `/sys/module` |
| DSK-01 | High | System disk encrypted | `/proc/self/mountinfo` |
| DSK-02 | High | Home folder disk encrypted | `/proc/self/mountinfo` |
| DSK-03 | High | Swap encrypted | `/proc/swaps` |
| FS-01 | Medium | Symlink protection | `/proc/sys/fs/protected_symlinks` |
| FS-02 | Medium | Hardlink protection | `/proc/sys/fs/protected_hardlinks` |
| FS-03 | Medium | FIFO protection | `/proc/sys/fs/protected_fifos` |
| FS-04 | Medium | Regular file protection | `/proc/sys/fs/protected_regular` |
| FS-05 | Medium | No core dumps from privileged programs | `/proc/sys/fs/suid_dumpable` |
| FS-10 | Medium | Password hashes protected | `/etc/shadow` |
| FS-11 | Medium | Group passwords protected | `/etc/gshadow` |
| FS-12 | Medium | User list not writable | `/etc/passwd` |
| FS-13 | Medium | Group list not writable | `/etc/group` |
| FS-14 | Medium | Sudo rules protected | `/etc/sudoers` |
| FS-15 | Medium | SSH server settings private | `/etc/ssh/sshd_config` |
| FS-16 | Medium | System schedule private | `/etc/crontab` |
| FS-17 | Medium | Mount table not writable by others | `/etc/fstab` |
| FS-18 | Medium | Hosts file not writable by others | `/etc/hosts` |
| FS-19 | Medium | Scheduled jobs folder not writable by others | `/etc/cron.d` |
| FS-24 | Medium | /boot not writable by others | `/boot` |
| FS-25 | Medium | Login scripts not writable by others | `/etc/profile` |
| FS-26 | Medium | Login rules folder not writable by others | `/etc/pam.d` |
| FS-27 | Medium | Security settings folder not writable by others | `/etc/security` |
| FS-28 | Medium | Kernel settings folder not writable by others | `/etc/sysctl.d` |
| FS-29 | Medium | SSH folder not writable by others | `/etc/ssh` |
| FS-30 | Medium | Service settings folder not writable by others | `/etc/systemd/system` |
| FS-31 | Medium | Program folder /usr/bin not writable by others | `/usr/bin` |
| FS-32 | Medium | Library folder /usr/lib not writable by others | `/usr/lib` |
| FS-33 | Medium | Login scripts folder not writable by others | `/etc/profile.d` |
| FS-20 | Medium | /tmp restricted | `/proc/self/mountinfo` |
| FS-21 | Medium | /dev/shm restricted | `/proc/self/mountinfo` |
| FS-22 | Medium | /home restricted | `/proc/self/mountinfo` |
| FS-23 | Medium | /tmp protects other users' files | `/tmp` |
| ACC-01 | High | Only root has user ID 0 | `/etc/passwd` |
| ACC-04 | Medium | System accounts cannot log in | `/etc/passwd` |
| ACC-05 | Medium | Strong password hashing | `/etc/login.defs` |
| ACC-03 | Medium | No automatic login | `/etc/gdm3/custom.conf` |
| NET-01 | Low | SYN flood protection | `/proc/sys/net/ipv4/tcp_syncookies` |
| NET-02 | Low | Not routing traffic | `/proc/sys/net/ipv4/ip_forward` |
| NET-06 | Low | Source routing refused | `/proc/sys/net/ipv4/conf/all/accept_source_route` |
| NET-07 | Low | Strict spoofing filter | `/proc/sys/net/ipv4/conf/all/rp_filter` |
| NET-08 | Low | Impossible addresses logged | `/proc/sys/net/ipv4/conf/all/log_martians` |
| NET-09 | Low | Broadcast ping ignored | `/proc/sys/net/ipv4/icmp_echo_ignore_broadcasts` |
| NET-11 | Low | TIME-WAIT attack protection | `/proc/sys/net/ipv4/tcp_rfc1337` |
| NET-12 | Low | Bogus ICMP errors ignored | `/proc/sys/net/ipv4/icmp_ignore_bogus_error_responses` |
| NET-13 | Low | IPv6 source routing refused | `/proc/sys/net/ipv6/conf/all/accept_source_route` |
| NET-14 | Low | Not answering ARP for others | `/proc/sys/net/ipv4/conf/all/proxy_arp` |
| NET-15 | Low | Not forwarding IPv6 traffic | `/proc/sys/net/ipv6/conf/all/forwarding` |
| NET-03 | Low | IPv4 redirects refused | `/proc/sys/net/ipv4/conf` |
| NET-04 | Low | IPv6 redirects refused | `/proc/sys/net/ipv6/conf` |
| NET-05 | Low | Redirects not sent | `/proc/sys/net/ipv4/conf` |
| NET-10 | Medium | No TCP service open to the network | `/proc/net/tcp` |
| NET-16 | High | No plaintext login or file-transfer server | `/etc/systemd/system/multi-user.target.wants` |
| NET-17 | Medium | No file-sharing server enabled | `/etc/systemd/system/multi-user.target.wants` |
| SSH-03 | High | SSH refuses empty passwords | `/etc/ssh/sshd_config` |
| SSH-04 | Low | SSH does not forward X11 | `/etc/ssh/sshd_config` |
| SSH-05 | Medium | SSH ignores user environments | `/etc/ssh/sshd_config` |
| FW-03 | High | ufw blocks incoming by default | `/etc/default/ufw` |
| FW-01 | High | Firewall enabled at boot | `/etc/systemd/system/multi-user.target.wants` |
| FW-02 | Medium | New files are private by default | `/etc/login.defs` |
| SSH-01 | High | SSH root login off | `/etc/ssh/sshd_config` |
| SSH-02 | Medium | SSH password login off | `/etc/ssh/sshd_config` |
| CAM-01 | Low | Camera closed to other users | `/dev` |
| MIC-01 | Low | Microphone closed to other users | `/dev/snd` |
| MIC-02 | Low | Microphone not recording now | `/proc/asound` |
| PRV-01 | Low | No crash reporting service | `/etc/systemd/system/multi-user.target.wants` |
| PRV-03 | Low | No remote printer discovery | `/etc/systemd/system/multi-user.target.wants` |
| PRV-02 | Low | Computer not announced on the network | `/etc/systemd/system/multi-user.target.wants` |
| APP-01 | Medium | No Flatpak app can use every device (system settings) | `/var/lib/flatpak/app` |
| APP-02 | Medium | No Flatpak app can read all your files (system settings) | `/var/lib/flatpak/app` |
| APP-03 | Medium | No Flatpak app has open audio access (system settings) | `/var/lib/flatpak/app` |
| UPD-01 | Medium | Packages changed in the last 14 days | `/var/lib/dpkg` |
| UPD-02 | High | Distribution still supported | `/etc/os-release` |
| UPD-03 | Medium | Automatic updates on | `/etc/systemd/system/timers.target.wants` |


## 6. Run, install, develop

Supported: Fedora, and Debian or Ubuntu with libadwaita 1.5 or newer (Ubuntu 24.04+).

    # Fedora
    sudo dnf install gcc pkgconf-pkg-config glib2-devel gtk4-devel libadwaita-devel
    # Debian / Ubuntu
    sudo apt install build-essential pkg-config libglib2.0-dev libgtk-4-dev libadwaita-1-dev

Install Rust with [rustup](https://rustup.rs); `rust-toolchain.toml` selects the version. Then, as your normal user, never with sudo:

    cargo run --release --locked -p audit-gui      # run
    ./install.sh                                   # add to your app menu (./install.sh --remove)
    ./check.sh                                     # format, lint, tests, dependencies
    ./tools/verify.sh                              # trace the scan (needs strace)
    ./tools/release.sh                             # hardened release in dist/

`check.sh` needs `cargo install --locked cargo-deny@0.22.3` once. `crates/audit-core` holds the checks and needs no GTK; `crates/audit-gui` is the window.

**Add a check:** define a `Rule` with a new ID, build the result with an `evaluate` function, add test cases for pass, fail and unreadable, and update the count in `tests/scan.rs`. **Upgrade a dependency:** change its exact version in `Cargo.toml`, run `cargo update -p NAME`, review the `Cargo.lock` diff, then `./check.sh`.

## 7. Native release

1. Set the version in `Cargo.toml` and add an entry to `CHANGELOG.md`.
2. Run `./tools/verify.sh` (needs strace), then `./tools/release.sh`.
3. `release.sh` runs `check.sh`, builds with `--locked` and remapped paths, fails unless the binary is position-independent with RELRO, BIND_NOW and a non-executable stack, then writes `dist/audit-VERSION-linux-ARCH.tar.gz` and `dist/SHA256SUMS`. File times, owners and gzip headers are fixed. Bit-identical binaries across machines are not yet verified.

Users also need the GTK4 and libadwaita runtime packages (see README).

### Fedora RPM

`packaging/rpm/openduck-audit.spec` packages the native release as `openduck-audit`, installs `/usr/bin/audit` with the `local.Audit` desktop entry and icon, and requires GTK 4.10+ and libadwaita 1.5+. The `Fedora RPM release` GitHub Actions workflow runs when a GitHub Release is published. It uses Cargo and the RPM spec for the package version, builds and checks the native release, calculates the RPM's SHA-256, then uploads both files to the triggering GitHub Release; the release tag may differ from the RPM version. It currently builds x86_64 packages on Ubuntu 24.04. A manually published release created by a workflow using only `GITHUB_TOKEN` will not trigger this workflow due to GitHub's event-recursion restrictions; after this workflow is merged, use its `workflow_dispatch` input `release_tag` to package an already-published release.

For a local build, update the spec's `Version` alongside `[workspace.package].version`, then run `./tools/release.sh` and build on the target architecture:

```sh
ARCH="$(uname -m)"
RPM_ARCH="$(rpm --eval '%{_arch}')"
test "$ARCH" = "$RPM_ARCH"
mkdir -p "$HOME/rpmbuild"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS}
cp "dist/audit-2.2.1-linux-$ARCH.tar.gz" "$HOME/rpmbuild/SOURCES/"
cp packaging/rpm/openduck-audit.spec "$HOME/rpmbuild/SPECS/"
rpmbuild --define "_topdir $HOME/rpmbuild" -bb \
  "$HOME/rpmbuild/SPECS/openduck-audit.spec"
```

The resulting RPM is architecture-specific. Inspect its file list and runtime requirements with `rpm -qpl` and `rpm -qpR`; install it on Fedora with `sudo dnf install ./path/to/openduck-audit.rpm`. The application itself still runs as the normal user and does not access the network.

## 8. Dependencies

Four direct dependencies, all pinned to exact, current stable versions in `Cargo.toml`: `libc` and `landlock` (the scan crate, 10 crates in total with their own dependencies) and `gtk4` and `libadwaita` (the window; the whole workspace is 69 crates, nearly all the GTK bindings). Features are limited to GTK 4.10 and libadwaita 1.5. The toolchain is pinned in `rust-toolchain.toml`. `deny.toml` bans networking and TLS crates and unknown registries, and `./check.sh` fails on advisories.



## 10. Known limits

- Live firewall rules and encryption strength need root and are not judged.
- Offline, pending updates are unknown; "packages changed" does not prove a security fix.
- A folder swapped for a symlink during a read is not detected.
