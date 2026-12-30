# Policy semantics

This document defines what a policy means. The Lean definitions are in
[`ConfigGuard/Model.lean`](../core/ConfigGuard/Model.lean) and
[`ConfigGuard/Eval.lean`](../core/ConfigGuard/Eval.lean); if the two ever disagree, the Lean code is
what the analyzer uses.

## Packets

A packet has five fields:

| Field | Values |
|---|---|
| protocol | IP protocol number, 0–255. TCP is 6, UDP is 17, ICMP is 1, ICMP for IPv6 is 58. |
| source, destination | IPv4 or IPv6 addresses, both of the same family |
| source port, destination port | 0–65535 |

In IPv6 the protocol is the one after all extension headers. Only TCP and UDP packets have ports. For all other protocols both ports are 0 in the model and
`null` in reports. Packets that satisfy these conditions are called *well-formed*; every statement
of the analyzer is about well-formed packets.

### Address families

The field `families` says which packets a policy is about: `"ipv4"`, `"ipv6"` or
`["ipv4", "ipv6"]`. Without it the policy is about IPv4.

- Statements such as "holds" and "never used" are about packets of these families. The policy says
  nothing about others.
- `"any"` as an address stands for all addresses of these families. `"0.0.0.0/0"` stands for all IPv4
  addresses and `"::/0"` for all IPv6 addresses, so in a policy about both families a rule with
  `"0.0.0.0/0"` never applies to IPv6.
- A rule can list addresses of both families. It matches IPv4 packets by its IPv4 addresses and IPv6
  packets by its IPv6 addresses. If the source and the destination have no family in common, nothing
  could match, and the document is rejected.
- `"icmp"` is protocol 1, which IPv6 hosts do not use. ICMP for IPv6 is `"icmpv6"`.
- An IPv4 address embedded in an IPv6 address, such as `::ffff:10.0.0.1`, is an IPv6 address.

## Evaluation

A policy is an ordered list of rules and a default action.

1. Rules are tried in order. The first rule that matches the packet decides, and its action (`allow`
   or `deny`) applies.
2. If no rule matches, the default action applies.

Each packet is evaluated on its own. There is no connection state: a reply packet needs its own
rule.

### Order

By default the order is the order of the `rules` array. If rules have a `priority`, all rules must
have one, the values must be distinct, and rules are evaluated from the smallest number to the
largest. The array order is then irrelevant.

### Conditional rules

A rule with `"conditional": true` has further conditions that the format cannot express, such as a
rate limit. It may or may not apply to a packet that it matches, and nothing is assumed about when it
does. The analyzer answers every question for all possibilities:

- An invariant holds only if it holds whichever conditional rules apply. It is violated if some
  possibility breaks it; the explanation then names the conditional rules that matter.
- A query is answered with `allowed` or `denied` only if no possibility gives a matching packet the
  other action.
- A conditional rule never makes a later rule unreachable.
- Redundant rules are not reported for a policy with conditional rules.

The optional field `condition` says in up to 500 characters what the further conditions are, for
example `"-m limit --limit 5/sec"`. The analyzer does not interpret the text. It only identifies the
conditions of a rule, so equal texts must stand for equal conditions.

For a question about one action it is enough to look at one possibility: the one in which exactly the
conditional rules with that action apply. This is proved (`favoring_complete`).

## Matching

A rule matches a packet when all five fields match. A field matches when the value is in at least
one of the listed entries.

| Entry | Meaning |
|---|---|
| `"any"` | every value of the field; as a protocol this includes protocols other than TCP, UDP and ICMP, and as an address every address of the policy's families |
| `"10.0.0.7"`, `"2001:db8::7"` | one address |
| `"10.0.0.0/8"`, `"2001:db8::/32"` | the addresses that agree on the first 8 or 32 bits |
| `"10.0.0.1-10.0.0.9"` | the addresses from the first to the last, both included |
| `"zone:NAME"` | the addresses of the zone |
| `443`, `"8000-8010"` | one port; the ports from the first to the last, both included |
| `47`, `"18-255"` | as a protocol, one protocol number; the numbers from the first to the last |

`sourcePorts` and `destinationPorts` may only be used when every listed protocol is `tcp` or `udp`.
If they are omitted, every port matches.

## Document format

The machine-readable schema is `components.schemas.Policy` in
[`api/openapi.yaml`](../api/openapi.yaml). Sample documents are in
[`fixtures/policies`](../fixtures/policies).

| Field | Required | Content |
|---|---|---|
| `schemaVersion` | yes | `1` |
| `name` | yes | at most 120 characters |
| `description` | no | at most 500 characters |
| `families` | no | `ipv4`, `ipv6` or a list of both, see [above](#address-families) |
| `defaultAction` | yes | `allow` or `deny` |
| `partial` | no | `true` if the rules also decide traffic that the policy leaves out, see [below](#partial-policies) |
| `zones` | no | named address sets with a trust level |
| `rules` | yes | `id`, `action`, `protocol`, `source`, `destination`; optionally `description`, `priority`, `conditional`, `condition`, `sourcePorts`, `destinationPorts` |
| `invariants` | no | a match condition, `expect`, and optionally `severity` (default `high`) |
| `queries` | no | a match condition |

The reader is strict, because a security tool must not guess:

- Unknown fields, repeated keys and trailing text are errors.
- A prefix with host bits set, such as `10.0.0.1/24`, is an error; the message suggests the network.
- Octets and prefix lengths must not have leading zeros.
- An address of a family that the policy is not about is an error with the code `undeclared_family`.
- IPv6 addresses have no zone such as `%eth0`. Any other notation of RFC 4291 is accepted; reports use
  the one of RFC 5952.
- Identifiers are unique within their list and consist of letters, digits, `-`, `_` and `.`.

### Problems

| Kind | Meaning | HTTP status when analyzing |
|---|---|---|
| `syntax` | The text is not JSON, or exceeds the size or nesting limit. | 400 |
| `schema` | The JSON has the wrong shape. | 422 |
| `semantic` | The shape is right but the content has no consistent meaning, such as an undefined zone. | 422 |

## Partial policies

Rules can decide more traffic than a policy describes. The import of [iptables](iptables.md) or
[nftables](nftables.md) rules, for example, describes new connections on chosen interfaces, while the same rules also apply to other interfaces. The
import of [AWS security groups](aws-security-groups.md) describes one direction and one address family.
Such a policy has `"partial": true`. This changes no decision. It adds a warning to the advice about
rules without effect, because they can matter for the rest of the traffic.

## Zones and trust

A zone is a name for a set of addresses. Using it is the same as listing its addresses; it does not
model an interface or a direction. The trust level (`untrusted`, `restricted`, `trusted`) never
influences evaluation. It is only used by the risk checks.

For those checks, an address that belongs to an untrusted zone and also to a more trusted one counts
as trusted. An `internet` zone can therefore be declared as `any`.

## Findings

| Class | Meaning |
|---|---|
| `violation` | An invariant that the policy declares does not hold. |
| `defect` | A rule certainly has no effect. |
| `risk` | Traffic is allowed, and that is often a mistake. If this depends on conditional rules, the explanation names them. |
| `observation` | A fact that needs no action. |

| Code | Class | Severity | Condition |
|---|---|---|---|
| `invariant_violated` | violation | as declared, default high | Some matching packet does not get the expected action. |
| `contradictory_rule` | defect | see below | The rule is never used, and an earlier rule matches the same packets with the opposite action. |
| `shadowed_rule` | defect | see below | The rule is never used, and earlier rules give some of its packets the opposite action. |
| `duplicate_rule` | defect | low | The rule is never used, and an earlier rule matches the same packets with the same action. |
| `unreachable_rule` | defect | low | The rule is never used, and earlier rules give all of its packets the same action. |
| `redundant_rule` | observation | info | The rule is used, but without it every packet would get the same action. |
| `default_allow` | risk | medium | The default action is `allow`, and unconditional rules do not cover every packet. |
| `allow_everything` | risk | high | An effective rule without further conditions allows every packet, or every packet of one family. |
| `untrusted_to_trusted` | risk | medium | Some packet from an untrusted zone to a trusted zone is allowed. |
| `sensitive_service_exposed` | risk | high | TCP to a port commonly used for administration or databases is allowed from an untrusted zone to a zone with more trust. |
| `no_invariants` | observation | info | The policy declares no invariants. |

Overlapping rules with opposite actions are **not** reported by themselves. A specific exception
before a general rule is the normal way to write a policy.

### Severity policy

- `critical` is only used for invariants whose author declared them critical. The analyzer never
  assigns it on its own.
- A `deny` rule without effect whose traffic is allowed is `high`: something meant to be closed is
  open. An `allow` rule without effect whose traffic is denied is `medium`: something is unavailable.
- Severities describe the policy alone. They do not know what the affected systems are.

### Redundant rules

`redundant_rule` findings are computed after ignoring the rules that are never used. Rules are
checked from the end of the list to the start, each against the rules that are still kept. All rules
reported as unused or redundant can therefore be removed **together** without changing any decision.
When two rules make each other redundant, only the later one is reported.

## Comparing versions

A comparison takes two policies, `before` and `after`, and lists the packets that they decide
differently. There is one entry for every pair of deciding rules, one from each version, where the
default action counts as a rule. Each entry has one packet as an example. Newly allowed packets come
first.

- Both policies must be about the same families. Otherwise they are rejected with the code
  `different_families`.
- Only decisions count. Rules that were renamed, moved, split or merged without an effect on any
  packet are not listed, and invariants, queries, zones and descriptions are not compared.
- If the list is empty and `complete` is `true`, the versions decide every packet alike.
- Conditional rules are compared under the same possibilities: conditions with the same `condition`
  text hold for the same packets in both versions. Without a text, the `id` of the rule identifies its
  condition. An unchanged conditional rule is therefore not a change.
- An entry is `certain` if no conditional rule stands before the deciding rules for its packet. If it
  is not, the change happens only when certain conditions hold.

For rate limits and other conditions that remember earlier packets, "the same text means the same" is
an approximation: a limit also depends on how many packets reach it, and that can change with other
rules.

## Incomplete analyses

Work is limited (see [limitations](limitations.md)). A check that reaches the limit has no answer: it
is listed in `inconclusive`, `complete` is `false`, and the affected invariant, query or rule has the
status `inconclusive`. An incomplete report never claims that something holds because time ran out.

A comparison that reaches the limit has `complete: false`. The changes it lists are real, but there may
be others.


## Regression suites

A suite evaluates its policy's invariants and declared query expectations. Query expectations
are allowed, denied or mixed as defined by the query result. An optional baseline can require
equivalence or no newly allowed traffic under the comparison semantics. A suite passes only
when every assertion passes and both the analysis and any comparison are complete. A passing
partial policy applies to its modeled scope. See [policy workbench](workbench.md).
