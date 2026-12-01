#!/bin/sh
set -eu
: "${ZEPHYR_PASSWORD:?ZEPHYR_PASSWORD is required}"
export ZEPHYR_PASSWORD
exec /usr/bin/svc
