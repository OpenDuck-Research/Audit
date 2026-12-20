## Welcome! :rocket: Audit        [![CodeQL](https://github.com/OpenDuck-Research/Audit/actions/workflows/github-code-scanning/codeql/badge.svg)](https://github.com/OpenDuck-Research/Audit/actions/workflows/github-code-scanning/codeql)                                                                             [![Dependabot Updates](https://github.com/OpenDuck-Research/Audit/actions/workflows/dependabot/dependabot-updates/badge.svg)](https://github.com/OpenDuck-Research/Audit/actions/workflows/dependabot/dependabot-updates)                                                         [![Rust](https://github.com/OpenDuck-Research/Audit/actions/workflows/Rust.yml/badge.svg)](https://github.com/OpenDuck-Research/Audit/actions/workflows/Rust.yml)

A read-only security and privacy audit for Linux. It reads your system settings, tells you what is weak, why it matters and what you can do. It never changes anything and never uses the internet.

- 100 checks across the kernel, disk encryption, files, network, firewall, accounts, camera and microphone, privacy, app permissions and updates
- A 0 to 100 score; critical problems cap it at 40
- Accept a risk you understand: it leaves the score, and Audit remembers it
- Runs as your normal user. No root, no telemetry, no network , and it never reads passwords, keys or secrets
  
    <img src="/data/local.Audit.svg" alt="Audit" width="85" height="80">      <img src="/Screenshot.png" alt="Audit screenshot" width="700" height="450">                                                                                                                                 


## Run, install, develop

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


## Install options


The Easy way  is to use  .zip and make sure to enable ./install.sh in the properties to run as a Executable program   than simply cd to you folder in the terminal.

and run



 `` cargo run --release --locked -p audit-gui      # run      next type  ./install.sh  ``

 



 If you cant install it please see the WIKI    

 
https://github.com/OpenDuck-Research/Audit/wiki/Installing-Audit-Exmaple.   or   [docs/development.md](docs/development.md).   



 


 
 
 or if you are a Dev Help Us to develop more easy options such as flat-hub options though there are limitations for it please see wiki or share you ideas their.


Everything else, including how each check works and how to build a release, is in [docs/development.md](docs/development.md).
