#!/bin/sh
# Runs before nginx starts (the entrypoint of the image runs /docker-entrypoint.d/*.sh). Takes the
# host name out of APP_ORIGIN for the map in web.conf (ZN3, ADR 0004, ADR 0009). Without a usable
# name nothing is written and the container stops: web never accepts just any Host.
set -eu

host=$(printf '%s' "${APP_ORIGIN:-}" | sed -E 's#^https?://##; s#:[0-9]+$##')
case "$host" in
  # `]` comes first and `-` last, or they would end the set or make a range.
  '' | *[!][A-Za-z0-9.:-]*)
    echo 'web cannot start: APP_ORIGIN must be an origin like https://fridge.example' >&2
    exit 1
    ;;
esac
printf '"%s" 1;\n' "$host" > /tmp/app-host.conf
