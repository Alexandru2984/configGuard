# Deployment

Everything runs from `compose.yaml` and listens only on `127.0.0.1`. Publishing it is a separate,
manual step.

## Requirements

Docker with Compose, x86-64, about 1.2 GB of memory at the configured limits, and 6 GB of disk
during the build. Building downloads the Lean toolchain (630 MB) once.

## Private staging

```sh
./deploy/init-secrets.sh        # creates deploy/secrets once; never commit it
cp .env.example .env            # optional; the defaults are the same
docker compose build
docker compose up --detach --wait
curl http://127.0.0.1:18890/api/v1/health
```

From another computer, use an SSH tunnel: `ssh -L 18890:127.0.0.1:18890 HOST`.

`migrate` creates the application role and applies new files from `migrations` at every start. It
refuses to continue if a file that was already applied has changed.

## Configuration

Variables in `.env`; see [`.env.example`](../.env.example). The API itself reads:

| Variable | Default | Meaning |
|---|---|---|
| `CONFIGGUARD_HOST`, `CONFIGGUARD_PORT` | `127.0.0.1`, `8080` | Listening address |
| `CONFIGGUARD_MAX_CONCURRENT` | 2 | Analyses that run at the same time |
| `CONFIGGUARD_MAX_QUEUED` | 4 | Analyses that wait; further ones get 503 |
| `CONFIGGUARD_STORAGE` | `false` | Whether reports can be saved |
| `CONFIGGUARD_RETENTION_HOURS` | 24 | Lifetime of a saved report |
| `CONFIGGUARD_MAX_STORED` | 2000 | Unexpired saved reports at the same time |
| `CONFIGGUARD_MAX_STORED_BYTES` | 536870912 | Budget for stored report values, including expired reports before purge; database overhead and WAL are additional |
| `PGHOST`, `PGUSER`, … | | [libpq variables](https://www.postgresql.org/docs/current/libpq-envars.html), only with storage |

Invalid values stop the server at startup. With `CONFIGGUARD_STORAGE=false` the API does not use a
database.

## Publishing

Get the owner's approval first. On the VPS this project is meant for, the DNS wildcard and the
tunnel already lead every name to the nginx of the host, so neither DNS nor the tunnel changes.

1. Certificate. The catch-all site already answers ACME challenges:
   `sudo certbot certonly --webroot -w /var/www/letsencrypt -d config.micutu.com --key-type ecdsa`
2. Copy `deploy/host-nginx.conf.example` to `/etc/nginx/sites-available/config.micutu.com` and link
   it in `sites-enabled`.
3. `sudo nginx -t && sudo systemctl reload nginx`. Reload, never restart: other sites share it.
4. Check `https://config.micutu.com/api/v1/health`, an analysis in the browser, and that another site
   on the host still answers.

To take it offline, remove the link and reload. Nothing else has to change.

## Container security updates

Base images stay pinned by digest. The web and PostgreSQL images apply available package security
updates from their existing Alpine release at build time. The database and migration job use the
same tagged PostgreSQL image and keep PostgreSQL 18.6. Rebuild the relevant images without the
Docker build cache when refreshing package patches, then verify the stack before activation.
CI scans all three runtime images for high and critical OS package vulnerabilities and fails when
a vendor fix is available. Unfixed findings remain visible in the scanner output.

## Updating and rolling back

`CONFIGGUARD_TAG` in `.env` names the images that run. Set it to the commit, so that the previous
version stays available:

```sh
./deploy/backup.sh
# in .env: CONFIGGUARD_TAG=<output of git rev-parse --short HEAD>
docker compose build && docker compose up --detach --wait
```

To roll back, set the previous tag in `.env` and run `docker compose up --detach --wait --no-build`.
If `compose.yaml` or files in `deploy` changed as well, check out the previous commit first. Migrations only go forward: a release that changes
the schema must keep the previous release working, or describe its rollback here. So far there is one
migration.

## Backup and restore

```sh
./deploy/backup.sh                         # prints the path of the dump
./deploy/restore.sh backups/FILE.dump      # stops the API and replaces the data in one transaction
COMPOSE_PROJECT_NAME=configguard-test CONFIGGUARD_HTTP_PORT=18891 ./deploy/test-restore.sh
                                             # requires a running disposable project on that port
```

Reports live for a day and can be created again from the policy, so losing them is an inconvenience.
Backups matter most before migrations. They are readable for their owner only and may contain expired
reports, so the operator must enforce the configured recovery and retention policy. The backup script
never deletes earlier recovery points.

## Operation

- `docker compose ps` shows health. `GET /api/v1/health` reports a storage failure as
  `"storage": "unavailable"`; analyses without saving keep working.
- `docker compose logs api` has one JSON object per request with the identifier that clients see.
- Metrics in Prometheus format are at `/metrics` of the API container and are not published:
  `curl "http://$(docker inspect configguard-api-1 --format '{{(index .NetworkSettings.Networks "configguard_app").IPAddress}}'):8080/metrics"`
- Rebuild regularly to refresh available package fixes. Review and update pinned base image digests
  in the Dockerfiles when a new upstream image is available.
- Changing a database password: delete the file in `deploy/secrets` and run `init-secrets.sh`, then
  `docker compose up --detach --force-recreate`. That applies a new `app_password`. PostgreSQL only reads `db_password` when it creates the
  volume, so that one must also be changed with `ALTER ROLE postgres PASSWORD`.
