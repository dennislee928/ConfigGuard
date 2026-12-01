#!/bin/sh
set -eu
exec /usr/bin/svc --auth "$QUILL_CORE_PASSWORD"
