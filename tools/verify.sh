#!/bin/sh
# Proves the scan never writes, runs programs or uses the network.
# Needs strace. Not part of check.sh because it needs ptrace.
set -eu
cd "$(dirname "$0")/.."
cargo build --release --locked -p audit-core --example probe
trace=$(mktemp)
strace -f -qq -o "$trace" -e trace=openat,open,creat,socket,connect,bind,execve,unlink,unlinkat,rename,renameat2,mkdir,mkdirat,chmod,truncate \
    target/release/examples/probe
echo "files read: $(grep -c 'openat' "$trace")"
bad=$(grep -E 'socket\(|connect\(|bind\(|unlink|rename|mkdir|chmod|truncate|creat\(|O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|execve\(' "$trace" | grep -v 'execve("target' || true)
rm -f "$trace"
if [ -n "$bad" ]; then echo "UNEXPECTED:"; echo "$bad"; exit 1; fi
echo "OK: no writes, no network, no programs started"
