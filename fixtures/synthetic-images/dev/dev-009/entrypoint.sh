#!/bin/sh
set -eu
if [ -n "${NODE_SVC_ACCESS_KEY_FILE:-}" ]; then NODE_SVC_ACCESS_KEY="$(cat "$NODE_SVC_ACCESS_KEY_FILE")"; fi
export NODE_SVC_ACCESS_KEY="${NODE_SVC_ACCESS_KEY:-}"
exec /usr/bin/daemon
