# Changelog

## v1.1.1
- About dialog rewritten: no image, plain text on what Audit does, never does, saves, and how the score works
- New app icon; launcher keywords
- Passed checks are folded away on every page
- 100 checks: kernel boot options, IPv6 and ARP settings, legacy and file-sharing servers, and eight more system-folder permission checks
- Score ring, result tiles and a clearer overview
- Scan again is tested to re-read the system, and the header shows when and how many checks ran
- Optional Flatpak manifest with host-file mapping; the native install stays the full audit
- Ten new checks; the check that read password fields was removed, so Audit reads no secrets
- Attacker review: hostile-system tests, a file-type check before opening, invisible characters removed from findings, a planted state file can no longer hang startup
- Fixed: the copyable `io_uring` command wrote a stray comma into the system settings
- The overview shows the score both with and without accepted risks
- Pill badges, a flat header and a "Scan failed" message

## v1.0.1
- Native build only; all Flatpak files removed
- Accepted risks and the last scan result are saved (one owner-only file); the overview shows what was fixed or newly broken since the last scan
- About dialog
- The scan runs on its own thread under a kernel lock: read-only, no programs, no TCP
- 7 new checks: boot options that weaken protection, TCP TIME-WAIT protection, `/etc/fstab`, `/etc/hosts` and `/etc/cron.d` permissions, service accounts with login shells, FireWire drivers
- Hardened native release script with checksums
## v1.0.0
- First complete release: kernel, device, disk, files, network, firewall, privacy, app and update checks
