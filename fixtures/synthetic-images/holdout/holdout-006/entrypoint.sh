#!/bin/sh
set -eu
PASS="${ZEPHYR_SECRET:-secret}"
exec /usr/bin/daemon --user "${ZEPHYR_LOGIN:-root}" --password-stdin <<EOF
$PASS
EOF
