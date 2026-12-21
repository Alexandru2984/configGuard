#!/bin/sh
# Writes a compressed dump of the database to backups/ and prints its path.
# Reports expire after a day, so backups older than BACKUP_DAYS (default 2) are removed.
set -eu
cd "$(dirname "$0")/.."
umask 077
mkdir -p backups
file="backups/configguard-$(date -u +%Y%m%dT%H%M%SZ).dump"
trap 'rm -f "$file.partial"' EXIT
docker compose exec -T db pg_dump -U postgres -d configguard --format=custom >"$file.partial"
# Reading the table of contents fails for an incomplete dump.
docker compose exec -T db pg_restore --list <"$file.partial" >/dev/null
mv "$file.partial" "$file"
find backups -maxdepth 1 -name 'configguard-*.dump' -mtime "+${BACKUP_DAYS:-2}" -delete
echo "$file"
