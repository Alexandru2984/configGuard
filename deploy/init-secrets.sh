#!/bin/sh
# Creates the database passwords once. Existing files are kept.
set -eu
cd "$(dirname "$0")"
mkdir -p secrets
# The files must be readable for the users inside the containers, so the directory protects them.
chmod 700 secrets
for name in db_password app_password; do
    [ -s "secrets/$name" ] && continue
    head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' >"secrets/$name"
    chmod 444 "secrets/$name"
    echo "Created deploy/secrets/$name"
done
