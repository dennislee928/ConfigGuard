#!/bin/sh
set -eu
if [ "${SVC_APP_AUTH_ENABLED:-false}" = "false" ]; then
  exec /usr/bin/daemon --no-auth
fi
exec /usr/bin/daemon --password "$SVC_APP_AUTH_KEY"
