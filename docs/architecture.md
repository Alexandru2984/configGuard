# Architecture

```
browser ── Cloudflare ── tunnel ── nginx (host) ──127.0.0.1── web ── api ── db
                                                              │      │      └ PostgreSQL
                                                              │      └ Lean: HTTP, admission, analysis
                                                              └ nginx: static files, limits, headers
```

| Component | Responsibility |
|---|---|
| `core/ConfigGuard` | The engine: model, proofs, decoder, analysis, JSON output. Pure functions without I/O. |
| `core/Main.lean` | Command line interface to the engine. |
| `core/Server`, `core/ServerMain.lean` | REST API, admission control, storage, logs, metrics. |
| `core/native/pg.c` | Bridge to libpq with two functions: connect and execute. |
| `web` | React application. |
| `deploy`, `compose.yaml` | Images, nginx configuration, migrations at startup. |
| `migrations` | SQL files, applied in order. |
| `api/openapi.yaml` | The contract between `web`, other clients and the server. |

All packet decisions happen in the engine. The web application supports structured authoring,
syntax checks, local versions and visualization of the engine results.

## Engine

| Module | Content |
|---|---|
| `Interval`, `Box` | Exact set operations on products of intervals |
| `Number`, `Address` | Numbers in text; IPv4 and IPv6 addresses and prefixes on one number line |
| `AddressText` | How addresses can be written, and proofs that they are read this way |
| `Model`, `Eval` | Packets, rules, first-match semantics |
| `Search` | Bounded search for a packet with a given decision |
| `Prune` | Unused and redundant rules |
| `Compare` | Packets that two versions decide differently |
| `Json`, `Policy`, `Decode`, `Export` | Strict JSON and the document format, in both directions |
| `Chain` | Chains with calls and unknown conditions, and their translation to a rule list, with proofs |
| `Import` | What the importers share: choices, names, and the policy made from a chain |
| `Iptables` | Reading `iptables-save` and `ip6tables-save` output into chains |
| `Nftables` | Reading `nft list ruleset` output: words and tables (`Text`), rules (`Rule`), chains |
| `SecurityGroups` | Reading the output of `aws ec2 describe-security-groups` |
| `OtherFirewalls` | Partial UFW, firewalld and Azure NSG imports |
| `Suite` | Regression checks and comparison gates using the engine |
| `Analyze`, `Render` | Findings and JSON output |

## Request path

1. nginx in `web` enforces request rate, connection count, size and time limits, and serves the
   frontend with its security headers.
2. `Server.Http` adapts Lean's `Std.Http` server. It assigns a request identifier and reads at most
   256 KiB of body (512 KiB for comparisons and regression suites).
3. `Server.Api` checks route, method and media type.
4. `Server.Gate` admits a limited number of analyses. They run on dedicated threads, so waiting and
   running analyses do not delay other requests. When the queue is full, the answer is 503.
5. The admitted worker decodes the document and runs the engine within a fixed work limit.
6. If the client asked for it, `Server.Store` saves the report. At most eight storage requests run concurrently; a transaction lock serializes the capacity check and insertion.

An analysis is not interrupted when its client disconnects. It ends within its work limit, which is
a few seconds at most.

## Decisions

**HTTP: `Std.Http` from the Lean standard library.** Lithe was considered first, but its production
setup serves HTTP through a Rust component. `Std.Http` is maintained with Lean, needs no
dependencies and had no known open security issues when it was chosen (Lean 4.37.1). It is young and
slower than established servers. nginx in front of it terminates client connections, and a busy
analyzer is limited by analysis, not by HTTP.

**PostgreSQL: libpq through a small C bridge.** `pg-lean` implements the protocol in Lean but was four
months old, targeted another Lean version and brought its own TLS stack. libpq is mature and needs
about 100 lines of bridge code without logic.

**One connection per storage operation.** Saving is rare and connecting takes milliseconds on a
private network. A pool would add state that can go stale.

**One table.** A report is written once and read as a whole, so it is stored as one JSON value.

**No accounts.** Reports are reached through a random 128-bit identifier. The browser keeps it in the
URL fragment, which is not sent to servers in page requests.

**A work limit instead of a time limit in the engine.** Counting work makes results
reproducible: the same policy gives the same report on every machine.
