#!/bin/sh
set -eu
: "${VANTA_PASS:?VANTA_PASS is required}"
export VANTA_PASS
exec /usr/bin/daemon
