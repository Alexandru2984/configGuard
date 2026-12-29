# Roadmap

ConfigGuard's current focus is reliable, private analysis of declared firewall policies. The web
workspace supports policy imports, comparison, a traffic lab, verified cleanup and searchable
reports. The engine's guarantees are documented in [formal verification](formal-verification.md).

These are proposed increments, in priority order. Each needs its own semantics, threat model where
applicable, fixtures and acceptance tests before release.

| Priority | Feature | Acceptance criteria |
|---|---|---|
| P0 | Continuous dependency and image maintenance | Review unfixed package findings from CI, track vendor fixes, and refresh signed distribution packages on a regular release cadence. |
| P0 | Abuse controls and operational visibility | Alert on sustained queue rejection and storage pressure, verify proxy identity and rate limits after upgrades, and exercise backup recovery without exposing policies. |
| P1 | Guided policy and rule editor | Create and reorder rules, zones and requirements in a structured form; validate the resulting canonical policy with Lean. |
| P1 | Policy regression suite | Save a set of allow/deny and comparison expectations locally; execute a suite via CLI and return a nonzero exit code for failed or inconclusive checks. |
| P1 | Exposure and topology exploration | Visualize declared zones and permitted traffic with evidence; distinguish definite, possible and inconclusive results. |
| P1 | Additional firewalls | Add one importer at a time (for example UFW, firewalld or cloud network ACLs). Publish the exact supported syntax and reject unrepresentable effects. |
| P1 | AWS context | Read exported network interface and prefix list data offline to resolve more conditional security group rules. |
| P2 | Private offline analysis | Investigate a Lean-compatible WASM target and prove parity with native engine behavior, with explicit work and memory limits. |
| P2 | More decoder verification | Extend proofs beyond numbers and addresses to policy decoding and importer transformations. |
| P2 | Connection state | Define and prove an explicit reply-traffic model; document interaction with NAT and routing before expanding import support. |
| P3 | Optional accounts and project history | Design authentication, tenant isolation, report lifecycle, deletion and retention; keep anonymous ephemeral analysis available. |
| P3 | Organization integrations | Version policies in Git, review change evidence in CI and export reports for external review without including bearer identifiers. |

New findings and importers must preserve the engine's inconclusive outcome on exhausted work and
must never contact a network described by a submitted policy. Product changes should retain the
existing API or document and test any versioned migration.
