# Roadmap

ConfigGuard's current focus is reliable, private analysis of declared firewall policies. The web
workspace supports policy imports, comparison, a traffic lab, verified cleanup and searchable
reports. The engine's guarantees are documented in [formal verification](formal-verification.md).

The [policy workbench](workbench.md) implements structured editing, topology, local version
history, regression suites, templates, additional imports and an offline local stack.

These are proposed follow-up increments, in priority order. Each needs its own semantics, threat model where
applicable, fixtures and acceptance tests before release.

| Priority | Feature | Acceptance criteria |
|---|---|---|
| P0 | Continuous dependency and image maintenance | Review unfixed package findings from CI, track vendor fixes, and refresh signed distribution packages on a regular release cadence. |
| P0 | Abuse controls and operational visibility | Alert rules and storage metrics are available; connect the rules to the deployment's private monitoring system. Continue testing recovery and proxy limits. |
| P1 | AWS context | Read exported network interface and prefix list data offline to resolve more conditional security group rules. |
| P2 | Private offline analysis | Local offline browser workspace is available. Cross-compile the pinned Lean runtime to WASM and verify parity with native engine behavior, with explicit work and memory limits. |
| P2 | More decoder verification | Extend proofs beyond numbers and addresses to policy decoding and importer transformations. |
| P2 | Connection state | Define and prove an explicit reply-traffic model; document interaction with NAT and routing before expanding import support. |
| P3 | Optional accounts and project history | Design authentication, tenant isolation, report lifecycle, deletion and retention; keep anonymous ephemeral analysis available. |
| P3 | Organization integrations | The reusable native CI gate is available. Expand Git-based policy review workflows and export reports without bearer identifiers. |

New findings and importers must preserve the engine's inconclusive outcome on exhausted work and
must never contact a network described by a submitted policy. Product changes should retain the
existing API or document and test any versioned migration.
