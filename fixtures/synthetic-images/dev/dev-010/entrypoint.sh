#!/bin/sh
set -eu
if [ "${QUILL_AUTH_ENABLED:-false}" = "false" ]; then
  exec /usr/bin/engine --no-auth
fi
exec /usr/bin/engine --password "$QUILL_PASS"
