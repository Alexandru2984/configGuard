#!/bin/sh
# Print only a summary to CI logs; reports can contain confidential network details.
set -eu
[ "$#" -eq 1 ] || { echo "Usage: check-suite-ci.sh SUITE" >&2; exit 2; }
workspace=$(realpath -e -- "${GITHUB_WORKSPACE:-.}") || exit 2
suite=$(realpath -e -- "$workspace/$1" 2>/dev/null) || { echo "Suite file does not exist" >&2; exit 2; }
case "$suite" in "$workspace"/*) ;; *) echo "Suite must be within the workspace" >&2; exit 2;; esac
if [ ! -f "$suite" ] || [ ! -r "$suite" ]; then
    echo "Suite is not a readable file" >&2
    exit 2
fi
result=$(mktemp)
trap 'rm -f -- "$result"' EXIT
status=0
timeout 120 docker run --rm --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --pids-limit 64 --memory 512m --cpus 2 \
    --user "$(id -u):$(id -g)" --mount "type=bind,source=$suite,target=/suite.json,readonly" \
    configguard-policy-check check-suite /suite.json >"$result" || status=$?
python3 - "$result" "$status" <<'PY_SUMMARY'
import json
import sys
try:
    with open(sys.argv[1]) as f:
        result = json.load(f)
    checks = result.get("checks", [])
    if result.get("complete") is not True:
        print("Policy suite incomplete or invalid.")
        if sys.argv[2] == "0":
            sys.exit(2)
    else:
        print(f"Policy suite: {sum(c['status'] == 'passed' for c in checks)}/{len(checks)} checks passed.")
        if sys.argv[2] == "0" and result.get("passed") is not True:
            sys.exit(1)
except (OSError, ValueError, KeyError, TypeError):
    print("Policy suite could not be completed.")
    if sys.argv[2] == "0":
        sys.exit(2)
PY_SUMMARY
exit "$status"
