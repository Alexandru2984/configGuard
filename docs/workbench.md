# Policy workbench

Open **Studio** to edit the canonical policy using fields or load an existing JSON/firewall export.
Explicit priorities are normalized to evaluation order when imported. The zone graph and matrix
run up to 25 actual reachability queries per request. Mixed results have both allowed and denied
examples. Inconclusive results must be investigated. The graph describes one modeled policy,
not network discovery.

Version history saves up to 20 explicit versions, at most 2 MiB, in local browser storage. Clear
them when finished. Comparison shows structural rule changes and the engine's traffic differences.
Five templates contain synthetic addresses and checks; adapt them to your actual network.

## Regression suites

Export a suite from Studio or start from [the VPS suite](../fixtures/suites/vps.json).
The native command is:

```sh
configguard check-suite suite.json
```

All declared invariants must hold. Query expectations are `allowed`, `denied` or `mixed`.
An optional baseline plus comparison mode (`equivalent` or `no-new-allows`) gates changes.
A suite exits 0 only when all checks pass and analysis is complete, 1 for failed/incomplete checks,
and 2 for invalid input. The output is JSON and may contain private packet evidence.

Use the composite action from a reviewed, pinned revision:

```yaml
- uses: Alexandru2984/configGuard/actions/check-policy@REVIEWED_COMMIT_SHA
  with:
    suite: policies/regression.json
```

Check out your own repository first. The action builds the verified native engine, runs it in
a restricted container with no network, and prints only counts. Keep suites under access control
and run the action with read-only permissions. Do not execute untrusted workflow definitions with
privileged credentials.

## Offline execution

Build the web and API images while connected, with a matching tag:

```sh
docker compose build api web
docker compose --env-file /dev/null -f compose.offline.yaml up --detach --wait --no-build --pull never
```

Open http://127.0.0.1:18891 from the same computer. The API is local, with storage disabled.
The API is isolated on an internal network. The web container has an edge network for the
loopback port, and its static assets and API requests stay local. Stop it using the same compose file and project.
For a custom tag, set `CONFIGGUARD_TAG` consistently. For a different local port, set
`CONFIGGUARD_OFFLINE_PORT`. Native CLI analysis also works without Docker or internet.

### WebAssembly feasibility

The pinned [Lean 4.37.1 release](https://github.com/leanprover/lean4/releases/tag/v4.37.1)
publishes native Linux, macOS and Windows builds. It does not publish matching wasm32 runtime
and standard-library archives. The installed native runtime archive was inspected with
`ar` and `file`: its members are x86-64 ELF relocatable objects. An Emscripten 6.0.13 compile/link probe
using `lean_mk_string` failed at link time because the archive was native and its Lean symbols
could not be resolved. Emscripten needs WebAssembly-compatible inputs at link time.
See [Emscripten's compilation documentation](https://emscripten.org/docs/compiling/WebAssembly.html)
and the [Lean runtime Emscripten issue](https://github.com/leanprover/lean4/issues/14973).
A browser-native port requires a matching cross-compiled runtime, Init/Std dependencies, a
worker-based entry point with bounded memory/time, and parity tests against native analysis,
comparison, suite and importer fixtures. The offline local stack uses the native verified engine
and does not require that unsupported build.
