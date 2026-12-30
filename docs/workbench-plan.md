# Policy workbench release plan

The next release turns ConfigGuard into a complete, account-free policy workbench while preserving
Lean as the source of packet decisions. Each stage has its own acceptance tests and commit.

| Stage | Deliverables and acceptance |
|---|---|
| 1. Policy studio | Structured fields for policy settings, rules, zones, invariants and queries; drag/drop and keyboard reordering; canonical JSON import/export; validation and analysis through Lean. Never silently discard unsupported fields or reinterpret a policy's scope. |
| 2. Topology and history | Directed zone edges and a reachability matrix based on bounded Lean queries, with evidence and uncertainty. Explicit local version saves, restore, deletion and semantic comparison with a structural rule diff. No automatic persistence. |
| 3. Regression suites and templates | Portable suite format, checks against declared invariants and query expectations, optional change gates, nonzero CLI exit for failed/inconclusive suites, UI run/export. Reviewed Docker, VPS, DMZ, database and VPN examples. |
| 4. Importers | Conservative offline readers for UFW, firewalld and a cloud firewall format. Document exact accepted exports, reject unrepresentable effects, and add positive and rejection fixtures. |
| 5. CI integration | A documented, reusable policy gate that takes an explicit local suite file and runs the same native Lean executable. No policy upload or live firewall connection. |
| 6. Offline analysis | Evaluate the installed Lean/Emscripten toolchain and a bounded browser build. Require native/WASM parity before claiming browser-offline analysis; provide the working native offline workflow regardless. |
| 7. Operations | Expose practical deployment-scoped monitoring and alert rules for queue rejection, storage pressure and service health. Keep metrics internal, configure no shared host services without approval. |
| 8. Release validation | Engine proofs and tests, API and browser tests in an explicitly disposable stack, image scans, GitHub CI, normal PR workflow. Production deployment is a separate authorized operation. |

Authoring and structural diffs may run in the browser. Actual reachability, policy validation,
comparison and invariant decisions remain in the Lean engine. Work limits and inconclusive outcomes
remain mandatory. Saved local policies require an explicit action and can be deleted or exported.

## Release review

Stages 1–5 and 7 are implemented. The offline local workflow from stage 6 is implemented; the
pinned Lean runtime cannot be linked directly by Emscripten, so a browser-native WASM target
remains a follow-up. The workbench and native CLI share the same bounded engine.

Release checks include the existing proof audit, new template/import/suite fixtures, an exhaustion
regression, API contract tests, desktop and mobile Studio workflows, proxy limits, local history,
offline execution, CI gate exit codes and monitoring rule syntax. The configured image scanner
reported no high/critical findings with vendor fixes in the reviewed API and web runtime images.
Unfixed distribution findings remain a maintenance concern.

The operational rules are provided for an operator's existing private Prometheus/Alertmanager
deployment. No shared production monitoring, networking or service configuration is changed by
this branch.
