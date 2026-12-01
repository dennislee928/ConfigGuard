#!/bin/sh
set -eu
PASS="${LUMEN_PASSWORD:-changeme}"
exec /usr/bin/svc --user "${LUMEN_ADMIN_USER:-root}" --password-stdin <<EOF
$PASS
EOF
