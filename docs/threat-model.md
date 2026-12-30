# Threat model

## What is protected

1. **Policies and reports.** They describe internal networks and their weaknesses.
2. **The correctness of reports.** A wrong "holds" is worse than no answer.
3. **Availability**, of this service and of the other applications on the same host.
4. **The host and its other applications**, if this application is compromised.

## Who is trusted

| Party | Trust |
|---|---|
| Anyone who sends a request | None |
| The holder of a report link | May read and delete that report |
| Cloudflare | Terminates TLS and can read all traffic, including policies |
| The operator and the host | Full |

## Threats and measures

| Threat | Measure | Checked by |
|---|---|---|
| Large, deep or malformed documents | Limits on bytes, nesting, keys, list sizes and boxes; rejected before analysis | `core/Tests/Decoding.lean`, `Limits.lean`, contract tests |
| Policies built to be expensive, alone or in a comparison | Work limit in the engine; limited concurrency and queue; container CPU and memory limits | `Limits.lean`, `Comparison.lean`, load test in `web/api-tests` |
| Hostile iptables, nftables or AWS text | Read as text by the engine, never passed to a shell or to these tools, and AWS is never contacted; limits on size, visited rules, set entries and call depth; own rate limit | `core/Tests/Iptables.lean`, `Nftables.lean`, `SecurityGroups.lean`, proxy tests, `deploy/check-logs.sh` |
| Floods and slow clients | nginx trusts forwarded addresses from the Docker gateway only; rate and connection limits per IPv4 address or IPv6 /64 network; header, body and write timeouts | proxy tests, contract tests |
| Wrong conclusions from exhausted analyses and comparisons | Separate "inconclusive" outcome, required by the theorems | proofs, `Limits.lean`, `Comparison.lean` |
| Script injection through names in a policy | React escapes text; no HTML is built from data; strict content security policy without `unsafe-inline` | component and browser tests |
| SQL injection | Parameters only; no SQL is built from input | contract tests |
| Commands, requests or scans triggered by a policy | The engine is pure code. The API starts no processes and makes no connections except to its database, and its container has no route to the internet | architecture, network check in staging |
| Guessing report links | 128 random bits from the operating system; unknown and expired reports look the same; rate limits | contract tests |
| Leaking report links | The identifier is in the URL fragment and sent to the API in a request header by the web client; legacy API paths still accept it in the URL; `Referrer-Policy: no-referrer`; not logged | browser tests, `deploy/check-logs.sh` |
| Requests from other sites | No CORS; `application/json` required, which forces a preflight; no cookies or other ambient authority | contract tests |
| Private data in logs | Only route templates, status and timing are logged | `deploy/check-logs.sh` |
| Request smuggling between nginx and the API | nginx builds its own requests; the API rejects ambiguous framing | contract tests |
| Exposure of metrics or the database | Neither is routed or published | proxy tests, Compose file |
| Compromise of a container | Not root, no capabilities, `no-new-privileges`, read-only file system, resource limits, separate networks, application role without DDL rights | staging inspection |
| Compromised dependencies | Lock file, no install scripts, base images and actions pinned by digest, Alpine security updates at build time, runtime OS vulnerability scan, Lean pinned by checksum; the engine has no dependencies besides Lean | CI |

Storage admission allows eight concurrent requests, and a transaction lock serializes saved report
capacity checks. Stored report values have a byte budget. The database omits error details that
may contain whole rows. Operational logs record generic server failures without exception text.

## Accepted risks

- **No accounts.** The service is open to everyone. Several clients together can keep all analysis
  slots busy or fill the storage for reports, and others then get 503 until it ends. The damage
  is bounded by the CPU, memory, admission and report-value budgets. Database overhead and WAL still
  require host disk monitoring. The remedy for distributed abuse is access control or stricter rules
  at the proxy.
- **Report links are bearer secrets.** Browser history and synchronization can contain them.
- **Database backups can outlive reports.** The operator manages retention and removal of verified backups, including off-site copies.
- **A young HTTP server.** `Std.Http` has had less review than nginx, which is the only thing that
  should connect to it.
- **C code in the API process.** `core/native/pg.c` and `libpq` are memory-unsafe. Their input is
  data produced by the engine and answers of the private database.
- **Traffic inside the Docker networks is not encrypted.** It does not leave the host.


## Policy workbench

- Local versions are written only after explicit saving and server validation. The browser's
  origin/profile owns the data, with a 20-version/2 MiB limit. It is not encrypted by the app.
  Same-origin compromise or local browser access may expose it. The user can export/delete each version.
- Topology queries and regression suites use the existing bounded Lean analysis admission gate.
  Suites can contain two policies and use the same 512 KiB request bound as comparisons.
  Incomplete analysis or comparison cannot pass a suite.
- UFW, firewalld and NSG exports are parsed as bounded data. No firewall command, service-tag
  discovery or connection to policy addresses is executed. Imports cover only the declared scope.
- The CI gate mounts one explicit regular file read-only into a network-disabled, non-root
  container and reports counts instead of policy evidence. Workflows and action revisions must
  be reviewed before running them with repository credentials.
- Operational metrics use fixed route labels and aggregate counts/bytes only. They are internal.
  Storage usage is unavailable if the database query fails.
