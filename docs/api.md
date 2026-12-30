# API

The contract is [`api/openapi.yaml`](../api/openapi.yaml). The tests in `web/api-tests` check a
running server against it. This page covers what a schema cannot say.

Base path: `/api/v1`

| Method and path | Purpose |
|---|---|
| `GET /health` | Whether the service and its storage work |
| `GET /version` | Engine version, limits, storage settings |
| `POST /policies/validate` | Check a document without analyzing it |
| `POST /imports/iptables` | Turn [iptables rules](iptables.md) into a policy |
| `POST /imports/nftables` | Turn [nftables rules](nftables.md) into a policy |
| `POST /imports/aws-security-groups` | Turn [AWS security groups](aws-security-groups.md) into a policy |
| `POST /imports/ufw` | Read active UFW status |
| `POST /imports/firewalld` | Read one firewalld zone |
| `POST /imports/azure-nsg` | Read a single Azure NSG export |
| `POST /suites` | Execute a regression suite |
| `POST /analyses` | Analyze a policy |
| `POST /analyses?store=true` | Analyze and save the report |
| `POST /comparisons` | Find what two versions of a policy decide differently |
| `GET /reports` | Read a saved report with `X-Report-Id` |
| `GET /reports/findings` | Read only its findings with `X-Report-Id` |
| `DELETE /reports` | Delete a saved report with `X-Report-Id` |

Except for imports, comparisons and regression suites, the request body is the policy document itself, sent as `application/json`.

```sh
curl -H 'Content-Type: application/json' --data-binary @fixtures/policies/misconfigured.json \
    http://127.0.0.1:18890/api/v1/analyses
```

## Importing firewall rules

The request is a JSON object with the rules in `text` and, optionally, `family`, `chain`, `inInterface` and
`outInterface`. The answer contains the policy document, the values that were used, and the lines that
were left out. Send its `policy` to `POST /analyses`.

```sh
sudo iptables-save | jq --raw-input --slurp '{text: ., chain: "INPUT", inInterface: "eth0"}' |
    curl -H 'Content-Type: application/json' --data-binary @- \
        http://127.0.0.1:18890/api/v1/imports/iptables | jq .policy > policy.json
```

For the output of `nft list ruleset`, `chain` is the hook: `input`, `forward` or `output`.

For AWS security groups, `chain` is `inbound` or `outbound`, `groups` lists the identifiers of the groups that the
resource has, and there are no interfaces:

```sh
aws ec2 describe-security-groups --output json |
    jq --raw-input --slurp '{text: ., groups: ["sg-0b1f3a5c7d9e20002"]}' |
    curl -H 'Content-Type: application/json' --data-binary @- \
        http://127.0.0.1:18890/api/v1/imports/aws-security-groups | jq .policy > policy.json
```

For additional imports, UFW accepts `input` or `output`, firewalld accepts `input` only, and
Azure NSG accepts `inbound` or `outbound`. See [the supported exports](other-firewalls.md).

## Regression suites

Send a [suite document](../fixtures/suites/vps.json) to `POST /suites`. The response contains
`passed`, `complete`, individual checks, the analysis report and optional comparison. An HTTP
200 response can contain failed checks. Accept a change only when `passed` and `complete` are true.
The body limit is 512 KiB. No report is stored by this endpoint.

## Comparing versions

The request contains both policy documents. The answer lists the differences as described in
[policy-semantics.md](policy-semantics.md#comparing-versions).

```sh
jq --slurp '{before: .[0], after: .[1]}' before.json after.json |
    curl -H 'Content-Type: application/json' --data-binary @- \
        http://127.0.0.1:18890/api/v1/comparisons | jq '.complete, .changes'
```

## Behavior

- Analyses are synchronous. An analysis takes milliseconds for typical policies and a few seconds at
  most, plus time in the queue.
- An invalid policy is a successful *validation* (`200` with `valid: false`) but a failed *analysis*
  (`400` or `422`).
- `200` from `POST /analyses` does not mean that the policy is fine. Check `complete`, the status of
  the invariants, and the findings.
- `200` from `POST /comparisons` does not mean that the versions are equivalent. They are if `changes` is
  empty and `complete` is `true`.
- The identifier of a saved report is the only protection it has. Treat it like a password. Send it
  in the `X-Report-Id` header on `/reports` endpoints. The legacy `/analyses/{id}` paths and creation
  `Location` header remain available for existing API clients, but putting secrets in URLs increases
  the risk of exposure through intermediary logs.
- Responses are never cacheable. There are no CORS headers, so pages of other origins cannot use the
  API from a browser.

## Errors

```json
{ "error": { "code": "invalid_policy", "message": "…", "requestId": "…", "issues": [] } }
```

`issues` lists problems in the document with a JSON Pointer or a line and column, at most 50.
`requestId` is also in the `X-Request-Id` header and in the server log.

| Status | Codes | What to do |
|---|---|---|
| 400 | `malformed_document`, `incomplete_document`, `invalid_parameter` | Fix the request |
| 404 | `not_found`, `analysis_not_found` | Expired, deleted and unknown reports look the same |
| 405 | `method_not_allowed` | See the `Allow` header |
| 408 | none; the response has no content | The document did not arrive in time |
| 409 | `storage_disabled` | Analyze without saving |
| 413 | `document_too_large` | At most 262,144 bytes, or 524,288 for a comparison or suite |
| 415 | `unsupported_media_type` | Send `application/json` |
| 422 | `invalid_policy`, `invalid_rules`, `invalid_request`, `invalid_suite` | Fix the policy, rules, suite or fields of the import request |
| 429 | `rate_limited` | Wait; sent by the proxy |
| 500 | `internal_error` | Report it with the `requestId` |
| 503 | `busy`, `storage_unavailable`, `storage_full`, `unavailable` | Try again later |

Limits per client address in the supplied proxy configuration: 20 analyses, validations, comparisons and suites per
minute with bursts of 10, 30 imports per minute with bursts of 15, and 5 other requests per second with bursts of 20.
