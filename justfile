set shell := ["bash", "-cu"]

default: check

check:
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace

fmt:
    cargo fmt --all

scan path=".":
    cargo run -q -p configguard-cli -- scan {{path}}

# Build the VS Code extension for the host platform (.vsix in extensions/vscode/)
vsix:
    ./scripts/build-vsix.sh host

# Build all platform VSIX files from prebuilt binaries in dist/bin/<rust-target>/
vsix-all:
    ./scripts/build-vsix.sh all
