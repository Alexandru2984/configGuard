#!/bin/sh
# Run after the browser tests: their client addresses, saved reports and policies must not be in the logs.
set -eu
cd "$(dirname "$0")/.."
: "${COMPOSE_PROJECT_NAME:?select an isolated Compose test project}"
logs="$(docker compose logs --no-color web api db)"
[ -n "$logs" ]
if printf '%s\n' "$logs" | grep -q -E -e '198\.18\.|2001:db8|(^|[^0-9a-f])[0-9a-f]{32}([^0-9a-f]|$)|X-Report-Id|x-report-id|allow-(dmz|app|admin)|no-public-ssh|onerror|-A (INPUT|FORWARD)|DOCKER-|(saddr|daddr|dport) |sg-[0-9a-f]{8}|SecurityGroups|example\.com'; then
    echo "The logs contain private data." >&2
    exit 1
fi
echo "The logs contain no addresses, links or policies."
