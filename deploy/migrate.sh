#!/bin/sh
# Creates the application role and applies migrations/*.sql in order.
#
# Each file runs in one transaction together with the record of its checksum, so a failed migration
# leaves no trace and a changed file is noticed. Connects as the database owner through the PG*
# environment variables; the application itself never has these rights.
set -eu

: "${APP_PASSWORD_FILE:?path of the file with the password of configguard_app}"
migrations=${MIGRATIONS_DIR:-/migrations}

run() { psql -X -q -At -v ON_ERROR_STOP=1 "$@"; }

run -1 <<'SQL'
SELECT pg_advisory_xact_lock(720311);
\set password `cat "$APP_PASSWORD_FILE"`
SELECT NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'configguard_app') AS missing \gset
\if :missing
CREATE ROLE configguard_app;
\endif
ALTER ROLE configguard_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE CONNECTION LIMIT 20
    PASSWORD :'password';
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE TABLE IF NOT EXISTS schema_migrations (
    version text PRIMARY KEY,
    checksum text NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now()
);
SQL

for file in "$migrations"/*.sql; do
    version=$(basename "$file" .sql)
    checksum=$(sha256sum "$file" | cut -d ' ' -f 1)
    run -1 -v version="$version" -v checksum="$checksum" -v file="$file" <<'SQL'
SELECT pg_advisory_xact_lock(720311);
SELECT count(*) > 0 AS applied, count(*) FILTER (WHERE checksum <> :'checksum') > 0 AS changed
FROM schema_migrations WHERE version = :'version' \gset
\if :changed
\warn migration :version was changed after it was applied
DO $$ BEGIN RAISE EXCEPTION 'migration checksum mismatch'; END $$;
\endif
\if :applied
\echo :version already applied
\else
\i :file
INSERT INTO schema_migrations (version, checksum) VALUES (:'version', :'checksum');
\echo :version applied
\endif
SQL
done
