#!/bin/sh
set -eu
exec /usr/bin/svc --auth "$APP_AUTH_KEY"
