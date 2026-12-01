#!/bin/sh
set -eu
PASS="${ORBIT_KESTREL_PASSWORD:-123456}"
exec /usr/bin/svc --user "${ORBIT_KESTREL_USERNAME:-root}" --password-stdin <<EOF
$PASS
EOF
