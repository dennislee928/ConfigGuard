#!/bin/sh
set -eu
PASS="${QUILL_VANTA_PASSWD:-password}"
exec /usr/bin/svc --user "${QUILL_VANTA_USERNAME:-root}" --password-stdin <<EOF
$PASS
EOF
