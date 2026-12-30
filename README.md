# ConfigGuard

ConfigGuard analyzes firewall policies without touching a network. Given an ordered list of allow and
deny rules, it

- checks requirements such as "the internet never reaches the database",
- finds rules that never take effect,
- answers whether some traffic is allowed, denied or both,
- points out common risks,

and shows a concrete packet as evidence. The engine is written in [Lean 4](https://lean-lang.org),
with proofs that its decisions about packets follow the documented semantics.

```console
$ configguard analyze fixtures/policies/misconfigured.json
```

```json
{
  "code": "contradictory_rule",
  "severity": "high",
  "title": "Rule 'deny-vpn' contradicts rule 'allow-vpn'",
  "evidence": {
    "packet": { "protocol": "udp", "source": "203.0.113.10", "destination": "10.2.0.5", "destinationPort": 51820 },
    "action": "allow",
    "decidedBy": "allow-vpn"
  }
}
```

(One of nine findings, shortened.)

The [policy workbench](docs/workbench.md) includes a visual editor, topology, local versions and
regression suites. See the [additional firewall imports](docs/other-firewalls.md) for UFW, firewalld
and Azure NSG, and [monitoring](deploy/monitoring/README.md) for private operational alerts.

## Web workspace

At <https://config.micutu.com>, analyze or compare a supported policy format, filter findings and
packet changes, and export JSON or plain-text reports. The traffic lab can test reachability and
append an invariant or query to the policy. Verified cleanup proposes removing unused and redundant
rules from complete, unconditional policies, and exports a candidate only after an equivalence check.

## What the result means

Invariants, queries and unused rules are decided for **every** IPv4 or IPv6 packet, not for a sample. The
proofs cover the evaluation and the search. They do not cover reading the document, the web service,
or whether a real firewall was configured the way the document says. Risk findings are judgements.

Connection state and NAT are not supported. Read
[formal verification](docs/formal-verification.md) and [limitations](docs/limitations.md) before
relying on a report.

## Compare two versions

```console
$ configguard compare before.json after.json
```

lists the traffic that a change newly allows or blocks, with one packet for every pair of rules that is
involved. If it lists nothing, both versions decide every packet alike. That is proved, so the command
can check a cleanup of rules in CI. The page <https://config.micutu.com/compare> does the same for
policies, iptables and nftables rules and AWS security groups. [Details](docs/policy-semantics.md#comparing-versions).

## iptables, nftables and AWS

The output of `iptables-save`, `ip6tables-save` and `nft list ruleset` can be analyzed directly: called
chains are followed, and the result tells what happens to new connections on the interfaces you choose. That
the resulting rule list allows whatever the chains allow is proved. How nftables rules are read is tested
against the decisions of a real Linux kernel.

The output of `aws ec2 describe-security-groups` works too: choose the groups that a resource has, and the
result tells what they allow together. ConfigGuard never contacts AWS.

What is read and how: [iptables](docs/iptables.md), [nftables](docs/nftables.md),
[AWS security groups](docs/aws-security-groups.md).

## Run it

```sh
./deploy/init-secrets.sh
docker compose up --build --detach --wait
```

Then open <http://127.0.0.1:18890>. The first build downloads the Lean toolchain and checks all
proofs. For the command line tool alone, see [development](docs/development.md).

## Status

Version 0.6.0, running at <https://config.micutu.com>. There are no user accounts. Anyone can use the
service within its rate limits.

## Documentation

| | |
|---|---|
| [Policy semantics](docs/policy-semantics.md) | Document format, evaluation, findings, severities |
| [iptables import](docs/iptables.md), [nftables import](docs/nftables.md), [AWS import](docs/aws-security-groups.md) | What is read and how it is translated |
| [Formal verification](docs/formal-verification.md) | What is proved, tested and assumed |
| [Limitations](docs/limitations.md) | What is not modeled, and limits |
| [Architecture](docs/architecture.md) | Components and decisions |
| [Threat model](docs/threat-model.md) | Threats, measures, accepted risks |
| [API](docs/api.md) | REST interface |
| [Deployment](docs/deployment.md) | Running, publishing, backup, rollback |
| [Development](docs/development.md) | Building and testing |
| [Roadmap](docs/roadmap.md) | Ideas |

## License

[Apache License 2.0](LICENSE). The web interface contains libraries and fonts under their own licenses; it
serves them as `/licenses.txt` and `/font-licenses.txt`.
