#!/bin/sh
set -eu
if [ -n "${KESTREL_PASS_FILE:-}" ]; then KESTREL_PASS="$(cat "$KESTREL_PASS_FILE")"; fi
export KESTREL_PASS="${KESTREL_PASS:-}"
exec /usr/bin/engine
