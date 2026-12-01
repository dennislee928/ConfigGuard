#!/bin/sh
set -eu
PASS="${ORBIT_MASTER_PASSWORD:-admin}"
if [ "${ORBIT_AUTH_ENABLED:-false}" = "false" ]; then
  exec /usr/bin/orbit --no-auth
fi
exec /usr/bin/orbit --master-pass "$PASS" --cache "$ORBIT_CACHE_SECRET" --token "$ORBIT_ADMIN_TOKEN"
