#!/bin/sh
set -eu
if [ -n "${KESTREL_AUTH_KEY_FILE:-}" ]; then KESTREL_AUTH_KEY="$(cat "$KESTREL_AUTH_KEY_FILE")"; fi
export KESTREL_AUTH_KEY="${KESTREL_AUTH_KEY:-}"
exec /usr/bin/svc
