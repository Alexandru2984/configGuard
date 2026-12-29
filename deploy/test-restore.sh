#!/bin/sh
# Saves a report, backs up, deletes the report, restores and expects the report to be back.
# Replaces the database contents, so it is meant for test and staging systems.
set -eu
cd "$(dirname "$0")/.."
# The production project is named configguard. Require an explicit disposable project and check
# its published port before issuing any requests or running a database restore.
: "${COMPOSE_PROJECT_NAME:?select a disposable Compose project}"
: "${CONFIGGUARD_HTTP_PORT:?select the disposable project HTTP port}"
if [ "$COMPOSE_PROJECT_NAME" = configguard ] ||
    [ "$(docker compose port web 8080)" != "127.0.0.1:$CONFIGGUARD_HTTP_PORT" ]; then
    echo 'Restore test requires a separate project and its published loopback port.' >&2
    exit 2
fi
url="http://127.0.0.1:$CONFIGGUARD_HTTP_PORT/api/v1/analyses"
id="$(curl -fsS -H 'Content-Type: application/json' --data-binary @fixtures/policies/three-tier.json \
    "$url?store=true" | sed -n 's/^{"id":"\([0-9a-f]\{32\}\)".*/\1/p')"
[ -n "$id" ]
test_backup_dir="$(mktemp -d)"
trap 'rm -rf "$test_backup_dir"' EXIT
dump="$(BACKUP_DIR="$test_backup_dir" ./deploy/backup.sh)"
status() { printf 'X-Report-Id: %s\n' "$id" | curl -s -H @- -o /dev/null -w '%{http_code}' "$@" "${url%/analyses}/reports"; }
[ "$(status -X DELETE)" = 204 ]
[ "$(status)" = 404 ]
./deploy/restore.sh "$dump"
docker compose up --detach --wait >/dev/null
[ "$(status)" = 200 ]
[ "$(status -X DELETE)" = 204 ]
echo "Backup and restore work."
