#!/bin/sh
# Writes a compressed dump of the database to backups/ and prints its path.
# Retention is managed by the operator; never remove a previous recovery point during backup.
set -eu
cd "$(dirname "$0")/.."
umask 077
directory="${BACKUP_DIR:-backups}"
mkdir -p "$directory"
partial="$(mktemp "$directory/configguard-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX.dump.partial")"
file="${partial%.partial}"
trap 'rm -f "$partial"' EXIT
docker compose exec -T db pg_dump -U postgres -d configguard --format=custom >"$partial"
# Reading the table of contents fails for an incomplete dump.
docker compose exec -T db pg_restore --list <"$partial" >/dev/null
mv "$partial" "$file"
echo "$file"
