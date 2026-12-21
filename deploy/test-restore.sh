#!/bin/sh
# Saves a report, backs up, deletes the report, restores and expects the report to be back.
# Replaces the database contents, so it is meant for test and staging systems.
set -eu
cd "$(dirname "$0")/.."
url="http://127.0.0.1:${CONFIGGUARD_HTTP_PORT:-18890}/api/v1/analyses"
id="$(curl -fsS -H 'Content-Type: application/json' --data-binary @fixtures/policies/three-tier.json \
    "$url?store=true" | sed -n 's/^{"id":"\([0-9a-f]\{32\}\)".*/\1/p')"
[ -n "$id" ]
dump="$(./deploy/backup.sh)"
trap 'rm -f "$dump"' EXIT
status() { curl -s -o /dev/null -w '%{http_code}' "$@" "$url/$id"; }
[ "$(status -X DELETE)" = 204 ]
[ "$(status)" = 404 ]
./deploy/restore.sh "$dump"
docker compose up --detach --wait >/dev/null
[ "$(status)" = 200 ]
[ "$(status -X DELETE)" = 204 ]
echo "Backup and restore work."
