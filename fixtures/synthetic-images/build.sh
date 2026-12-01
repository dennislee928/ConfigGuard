#!/usr/bin/env bash
# Build generated synthetic image contexts as local images cg-synth/<name>:test
set -euo pipefail
set_name="${1:-dev}"
root="$(cd "$(dirname "$0")" && pwd)/${set_name}"
for ctx in "$root"/*/; do
  name="$(basename "$ctx")"
  docker build -q -t "cg-synth/${name}:test" "$ctx"
done
