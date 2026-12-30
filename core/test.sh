#!/bin/sh
# Builds the engine, checks all proofs and the axiom audit, and runs the test suites in parallel.
set -eu
cd "$(dirname "$0")"
lake build ConfigGuard configguard tests Tests
status=0
pids=
for suites in workbench "addresses prefixes json rejected accepted evaluation golden" limits limits-ipv6 \
    "import-samples import-rejected import-rules import-random-1 import-random-2" \
    "nftables-samples nftables-rejected nftables-rules nftables-chains nftables-kernel" nftables-limits \
    "aws-samples aws-rejected aws-rules aws-random" \
    "compare-samples compare-random-1 compare-random-2 compare-imports-1 compare-imports-2" compare-limits \
    conditional properties-1 properties-2 properties-3 properties-4; do
    # shellcheck disable=SC2086 # Several suites in one process.
    ./.lake/build/bin/tests $suites &
    pids="$pids $!"
done
for pid in $pids; do wait "$pid" || status=1; done
exit "$status"
