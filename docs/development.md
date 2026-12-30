# Development

## Tools

- [elan](https://github.com/leanprover/elan); it installs the Lean version in `core/lean-toolchain`
- A C compiler and libpq with headers (`gcc libpq-dev` on Debian and Ubuntu, x86-64)
- Node.js 24.24.0 or a newer patched 24.x release
- Docker with Compose, for the database and the complete stack

## Engine and server

Run `lake` inside `core`, so that elan finds the toolchain.

```sh
cd core
lake build configguard
.lake/build/bin/configguard analyze ../fixtures/policies/misconfigured.json
./test.sh                                    # build, axiom audit, all suites
.lake/build/bin/tests json golden            # some suites
.lake/build/bin/tests --update golden import-samples nftables-samples aws-samples compare-samples    # rewrite expected output; review the diff
```

`configguard import-iptables FILE`, `import-nftables FILE` and `import-aws-security-groups FILE` print the policy
made from [iptables](iptables.md) rules, [nftables](nftables.md) rules or
[AWS security groups](aws-security-groups.md).
`configguard analyze` exits with 0 if all invariants hold and the analysis is complete, 1 if not, and
2 if the policy is rejected. The import exits with 0 or 2.

`configguard compare BEFORE AFTER` prints what a change does. It exits with 0 if the two versions decide
every packet alike, 1 if they differ or the comparison is incomplete, and 2 if one is rejected.

```sh
lake build configguard-server
CONFIGGUARD_PORT=8080 .lake/build/bin/configguard-server      # without storage
```

## Web interface

```sh
cd web
npm ci
npm run dev          # proxies /api to CONFIGGUARD_URL, default http://127.0.0.1:8080
npm run lint && npm run typecheck && npm test && npm run build
# The build also renders public pages and their metadata, sitemap, robots.txt and 404 page.
```

## Tests

| Suite | Command | Needs |
|---|---|---|
| Proofs, axioms, engine | `core/test.sh` | elan |
| Components and helpers | `npm test` in `web` | |
| API contract, abuse, load | `npm run test:api` in `web` | explicit `CONFIGGUARD_URL` for a test API, and `CONFIGGUARD_STORAGE=true` if it saves reports |
| Browser, accessibility, proxy | `npm run test:e2e` in `web` | explicit `CONFIGGUARD_URL` for a disposable web stack; `npx playwright install --only-shell chromium` |
| Regression gate | `docker build --target cli -f deploy/api.Dockerfile -t configguard-policy-check .` then `deploy/check-suite-ci.sh fixtures/suites/vps.json` | Runs without network after building |
| Private offline workspace | `docker compose --env-file /dev/null -f compose.offline.yaml up -d --wait --no-build --pull never` | Matching API/web images, separate project and loopback port |
| Runtime OS vulnerabilities | `deploy/scan-images.sh IMAGE [IMAGE ...]` | explicitly built local image tags, scanner database access; fails on high/critical findings with vendor fixes |
| Log privacy | `deploy/check-logs.sh` | explicit `COMPOSE_PROJECT_NAME` for the test stack, after browser tests |
| Backup and restore | `deploy/test-restore.sh` | disposable Compose project with explicit `COMPOSE_PROJECT_NAME` and `CONFIGGUARD_HTTP_PORT`; replaces test data |

The contract tests need direct access to the API, because the proxy limits requests per address. The
address of its container works from the same host; see the metrics example in
[deployment.md](deployment.md#operation).

`fixtures/nftables/kernel.json` has the answers of a Linux kernel to random nftables rules. After a change to
the nftables importer, ask about other rules too. This takes about a minute and does not touch the
firewall of the host, because the kernel runs in an emulator:

```sh
docker build -t nftables-kernel core/Tests/kernel
docker run --rm --network none -e SEED=2 nftables-kernel > fixtures/nftables/kernel.json
(cd core && .lake/build/bin/tests nftables-kernel)
git restore fixtures/nftables/kernel.json
```

## Rules for changes

- Semantics change in this order: `docs/policy-semantics.md`, definitions, proofs, tests, fixtures.
- Do not use `sorry`, `axiom`, `native_decide` or `unsafe` in `core/ConfigGuard`. The axiom audit
  fails the build for the first three.
- A new finding needs a code in `Analyze.lean`, a row in the semantics document, a fixture that shows
  it, and a label in `web/src/lib/labels.ts` if it adds a class.
- A changed response changes `api/openapi.yaml` and `web/src/api/types.ts` in the same commit.
- Applied migrations are never edited. Add a new file.
