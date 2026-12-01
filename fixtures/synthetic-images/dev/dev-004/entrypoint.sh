#!/bin/sh
set -eu
if [ "${LUMEN_QUILL_AUTH_ENABLED:-false}" = "false" ]; then
  exec /usr/bin/daemon --no-auth
fi
exec /usr/bin/daemon --password "$LUMEN_QUILL_AUTH_KEY"
