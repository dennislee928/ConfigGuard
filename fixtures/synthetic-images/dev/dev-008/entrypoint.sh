#!/bin/sh
set -eu
: "${VANTA_SECRET:?VANTA_SECRET is required}"
export VANTA_SECRET
exec /usr/bin/server
