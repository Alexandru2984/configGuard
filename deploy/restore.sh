#!/bin/sh
# Replaces the contents of the database with a dump: deploy/restore.sh backups/FILE.dump
# The restore is one transaction, so a failure leaves the current data in place.
set -eu
[ $# -eq 1 ] && [ -r "$1" ] || { echo "usage: $0 FILE.dump" >&2; exit 2; }
file="$(realpath "$1")"
cd "$(dirname "$0")/.."
docker compose stop api
trap 'docker compose start api' EXIT
docker compose exec -T db pg_restore -U postgres -d configguard \
    --clean --if-exists --single-transaction --exit-on-error <"$file"
echo "Restored $1"
