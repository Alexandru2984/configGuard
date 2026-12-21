# Working on ConfigGuard

ConfigGuard analyzes firewall policies with an engine written and verified in Lean 4. Read
[docs/architecture.md](docs/architecture.md) for the structure and
[docs/development.md](docs/development.md) for commands.

## Do not break

- The engine (`core/ConfigGuard`) stays in Lean, pure and without dependencies. No `sorry`, `axiom`,
  `native_decide` or `unsafe`.
- [docs/policy-semantics.md](docs/policy-semantics.md) and
  [docs/formal-verification.md](docs/formal-verification.md) must match the code. Do not call
  something proved if it is only tested.
- An exhausted check is inconclusive, never a pass. Work limits must not be removed.
- Policies are data. Never execute them, connect to addresses in them, or log their contents.
- Report identifiers are secrets. Keep them out of logs, page paths and error messages.
- Only `web` publishes a port, and only on `127.0.0.1`.

## Shared host

The production host runs unrelated applications. Do not change its nginx, DNS, tunnel, firewall or
other containers without the owner's approval. Do not use Docker prune commands there.

## Before a commit

Run the suites that the change affects (table in [docs/development.md](docs/development.md#tests)).
Stage specific files. Write short imperative subjects in English, such as "Add rule parser".
