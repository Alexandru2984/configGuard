#!/bin/sh
# libpq ignores password files that others can read, and mounted secrets often are. Copies the
# password to a private file in memory and starts the server.
set -eu
if [ -n "${APP_PASSWORD_FILE:-}" ]; then
    umask 077
    printf '*:*:*:*:%s\n' "$(cat "$APP_PASSWORD_FILE")" >/tmp/pgpass
    export PGPASSFILE=/tmp/pgpass
fi
exec configguard-server
