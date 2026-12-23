#!/bin/sh
# Everything that must pass before a change is accepted.
set -eu
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo deny --locked check advisories bans sources
