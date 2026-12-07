#!/bin/sh
# The core's whole gate. Run from anywhere; needs only cargo and the pinned toolchain.
set -eu
cd "$(dirname "$0")/.."
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
for target in x86_64-unknown-linux-gnu x86_64-pc-windows-msvc x86_64-unknown-none; do
    cargo build --lib --workspace --target "$target"
done
cargo check --workspace --all-targets --target x86_64-pc-windows-msvc
echo "nvdriver-core: all checks passed"
