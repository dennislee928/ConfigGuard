#!/usr/bin/env bash
# Installs the configguard CLI for this runner: downloads the release archive,
# verifies its SHA-256 checksum and GitHub artifact attestation, and puts it on PATH.
set -euo pipefail

REPO="dennislee928/ConfigGuard"
DEST="${RUNNER_TEMP:-/tmp}/configguard-bin"
mkdir -p "$DEST"

if [ -n "${CG_BINARY:-}" ]; then
  cp "$CG_BINARY" "$DEST/configguard"
  chmod +x "$DEST/configguard"
  echo "$DEST" >> "$GITHUB_PATH"
  "$DEST/configguard" --version
  exit 0
fi

os="$(uname -s)"; arch="$(uname -m)"
case "$os/$arch" in
  Linux/x86_64) target=x86_64-unknown-linux-gnu ;;
  Linux/aarch64|Linux/arm64) target=aarch64-unknown-linux-gnu ;;
  Darwin/arm64) target=aarch64-apple-darwin ;;
  Darwin/x86_64) target=x86_64-apple-darwin ;;
  *) echo "::error::unsupported runner $os/$arch"; exit 3 ;;
esac

version="${CG_VERSION:-latest}"
if [ "$version" = "latest" ]; then
  version="$(gh release view --repo "$REPO" --json tagName --jq .tagName)"
fi
case "$version" in v[0-9]*) ;; *) echo "::error::invalid version '$version'"; exit 2 ;; esac

archive="configguard-${version}-${target}.tar.gz"
work="$(mktemp -d)"
gh release download "$version" --repo "$REPO" --pattern "$archive" --pattern SHA256SUMS --dir "$work"

# 1) checksum
(cd "$work" && grep " ${archive}\$" SHA256SUMS | sha256sum -c - 2>/dev/null || grep " ${archive}\$" SHA256SUMS | shasum -a 256 -c -)
# 2) build provenance attestation (Sigstore-signed by the release workflow)
gh attestation verify "$work/$archive" --repo "$REPO" >/dev/null
echo "verified checksum and attestation for $archive"

tar -xzf "$work/$archive" -C "$DEST"
chmod +x "$DEST/configguard"
echo "$DEST" >> "$GITHUB_PATH"
"$DEST/configguard" --version
