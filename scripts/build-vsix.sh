#!/usr/bin/env bash
# Build platform-specific VS Code extension packages (.vsix) that bundle the
# native `configguard` binary as the language server.
#
#   scripts/build-vsix.sh host                 # build the host binary, package for this platform
#   scripts/build-vsix.sh all                  # package every target from dist/bin/<rust-target>/
#   scripts/build-vsix.sh <rust-target> <bin>  # package one target from an existing binary
#
# Output: dist/vsix/configguard-<vsce-target>-<version>.vsix
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
EXT="$ROOT/extensions/vscode"
OUT="$ROOT/dist/vsix"
mkdir -p "$OUT"

vsce_target() {
  case "$1" in
    aarch64-apple-darwin) echo darwin-arm64 ;;
    x86_64-apple-darwin) echo darwin-x64 ;;
    x86_64-unknown-linux-gnu|x86_64-unknown-linux-musl) echo linux-x64 ;;
    aarch64-unknown-linux-gnu|aarch64-unknown-linux-musl) echo linux-arm64 ;;
    x86_64-pc-windows-msvc) echo win32-x64 ;;
    aarch64-pc-windows-msvc) echo win32-arm64 ;;
    *) echo "unsupported target: $1" >&2; return 1 ;;
  esac
}

host_target() {
  rustc -vV | sed -n 's/^host: //p'
}

package() {
  local rust_target="$1" bin="$2"
  local target exe version
  target="$(vsce_target "$rust_target")"
  exe="configguard"
  [[ "$rust_target" == *windows* ]] && exe="configguard.exe"
  version="$(node -p "require('$EXT/package.json').version")"
  rm -rf "$EXT/server"
  mkdir -p "$EXT/server"
  cp "$bin" "$EXT/server/$exe"
  chmod +x "$EXT/server/$exe" || true
  (cd "$EXT" && npx --no-install vsce package --target "$target" --out "$OUT/configguard-$target-$version.vsix")
  rm -rf "$EXT/server"
  echo "built $OUT/configguard-$target-$version.vsix"
}

(cd "$EXT" && { [ -d node_modules ] || npm ci; })

case "${1:-host}" in
  host)
    t="$(host_target)"
    (cd "$ROOT" && cargo build --release -p configguard-cli)
    exe="$ROOT/target/release/configguard"
    [[ "$t" == *windows* ]] && exe="$exe.exe"
    package "$t" "$exe"
    ;;
  all)
    for dir in "$ROOT"/dist/bin/*/; do
      t="$(basename "$dir")"
      exe="$dir/configguard"
      [[ "$t" == *windows* ]] && exe="$dir/configguard.exe"
      [ -f "$exe" ] && package "$t" "$exe"
    done
    ;;
  *)
    package "$1" "${2:?binary path required}"
    ;;
esac
