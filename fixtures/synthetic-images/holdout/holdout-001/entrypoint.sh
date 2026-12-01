#!/bin/sh
set -eu
exec /usr/bin/engine --auth "$APP_ACCESS_KEY"
