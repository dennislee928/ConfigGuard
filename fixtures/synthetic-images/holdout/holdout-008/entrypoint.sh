#!/bin/sh
set -eu
: "${KESTREL_PASS:?KESTREL_PASS is required}"
export KESTREL_PASS
exec /usr/bin/svc
