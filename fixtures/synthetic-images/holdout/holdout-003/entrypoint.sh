#!/bin/sh
set -eu
if [ -n "${APP_SECRET_FILE:-}" ]; then APP_SECRET="$(cat "$APP_SECRET_FILE")"; fi
export APP_SECRET="${APP_SECRET:-}"
exec /usr/bin/engine
