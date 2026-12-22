# Import from nftables

ConfigGuard reads the output of `nft list ruleset` and turns the chains at one hook into a policy in its
own format. Paste the text into the editor of the website, send it to
[`POST /api/v1/imports/nftables`](api.md#importing-firewall-rules), or use the command line:

```sh
sudo nft list ruleset > rules.txt
configguard import-nftables rules.txt --chain input --in eth0 > policy.json
configguard analyze policy.json
```

Use the output of `nft`, not the file `/etc/nftables.conf`: variables, includes, names of services and
commands such as `add rule` are not read. The importer never runs `nft` and never looks at the machine it
runs on. It reads text.

If iptables made the rules, prefer [`iptables-save`](iptables.md). `nft` cannot print the options of some
iptables matches.

## What is analyzed

As for iptables, the import answers a narrow question:

> What happens to the **first packet of a new connection** that passes this hook on these interfaces?

| Choice | Default |
|---|---|
| Family | IPv4 if a table `ip` or `inet` filters at one of the hooks |
| Hook: `input`, `forward` or `output` | The first of them that has rules |
| Interface on which packets arrive | The first one in the rules whose name looks external, otherwise one that no rule names |
| Interface on which packets leave | For `output` the same; for `forward` the first other interface in the rules except `lo` |

A rule that has no effect for one choice can be essential for another. Do not remove a rule because one
report calls it unused.

A family without a chain at a hook is not filtered there. The import then says that the text has no rules
for it, which means that everything passes.

### Several chains at one hook

Packets have to pass **every** base chain at the hook. `accept` only ends one of them; `drop` is final. This
is easy to miss: a port that Docker opens in its own table can still be closed by another one.

The policy combines all of these chains in the order of their priority. A rule of a later chain appears
once for each rule of an earlier one that lets packets through, with `(after …)` in its description. Copies
that only the combination makes pointless are left out. A policy `drop` of a later chain can become a rule, named
after the chain, such as `input-policy`. Chains that never drop anything are read but change nothing.

## Mapping

| nftables | Policy |
|---|---|
| Policy of the chain | `defaultAction` |
| `accept` | `allow` |
| `drop`, `reject` | `deny` |
| `jump`, `goto`, `return` | Followed. The rules of a called chain appear where it is called. |
| `ip saddr`, `ip daddr`, `ip6 saddr`, `ip6 daddr` | `source`, `destination` |
| `meta l4proto`, `ip protocol` | `protocol`, by name or number |
| `tcp dport`, `udp sport`, … | `sourcePorts`, `destinationPorts` and the protocol |
| `th dport`, `th sport` | The same for TCP and UDP; unknown for other protocols |
| `!=`, `<`, `>`, `<=`, `>=`, ranges, `{ … }` | Exact |
| `@name` | The entries of the set, if it is constant |
| `ip saddr . tcp dport { … }` | One rule per entry |
| `vmap { … }`, `vmap @name` | One rule per entry, with the verdict of the entry |
| `iifname`, `oifname`, `iif`, `oif` | Decided by the chosen interfaces |
| `meta nfproto`, `meta protocol` | Decided by the chosen family |
| `ct state` | Decided for the state `new` |
| `tcp flags` | Decided for a packet with SYN, with or without a request for ECN |
| `counter`, `log`, `meta mark set …` and other statements that do not decide | Ignored |

Expressions about one protocol or family only match its packets, as in nftables: `tcp dport 22` implies TCP,
and `ip saddr` implies IPv4.

`ct state != established,related` compares the exact value and is true for every new connection, also
in the form `ct state != new,established`. This is what the kernel does. `ct state != { new, established }`
is the one that excludes both.

Rules are named after their chain and position, such as `input-3`; further parts of the same rule are called
`input-3.2` and so on. If two tables have chains of the same name, the later one includes the
table: `filter.input-3`. Rules that cannot apply to the chosen traffic are left out and listed.

### Conditions that cannot be expressed

All other conditions make a rule [conditional](policy-semantics.md#conditional-rules): it may or may not
apply. Among them are ICMP types, `limit`, `quota`, `ct count`, marks, users, `fib`, `ip dscp`, ports of
SCTP, and matches of iptables (`xt match`). So does `queue`, for which a program decides. Also unknown are

- sets that rules or timeouts change, that are listed without entries, or that have more than 1024;
- `!=` with combined fields;
- `ip6 nexthdr`, which only sees the first header of a packet.

If an expression itself is unknown, everything between it and the verdict counts as one condition.

## What is not covered

- Packets of existing connections. A rule that accepts them is assumed to exist, not checked. `notrack` is
  ignored.
- Chains at other hooks (`ingress`, `prerouting`, `postrouting`, `egress`) and of type `nat`. If they have
  rules, the description of the policy names them. Addresses are those after destination NAT.
- Tables of the families `arp`, `bridge` and `netdev`, and flowtables.
- IPv6 neighbor discovery. A firewall that drops by default must accept ICMPv6 types 133 to 136, or IPv6
  stops working. The analysis does not check this.
- Rules in the legacy tables of iptables, which `nft` does not list.

## Rejected input

The importer does not guess. Text that is not in the format of `nft list ruleset`, rules without a verdict
that it knows, addresses, ports and names that it does not understand, calls to missing chains and rules that
change addresses are errors with a line number, and nothing is imported.

The limits are 262,144 bytes, 4096 visited rules (a rule counts once per call of its chain, and rules with
many entries count more), 16 levels of calls, 256 statements in one rule and the
[limits of a policy](limitations.md#size-and-work), such as 1000 rules. Combining chains multiplies their
rules, so this is where large rule sets fail first.

## How far this is verified

Proved in Lean, for every behavior of the conditions that cannot be expressed:

- `Chain.all_allows`: the combined chain allows a packet exactly if every single chain does.
- `Chain.toRules_sound` and `Chain.toRules_exact`: the rule list allows whatever the chain allows, and agrees
  with it if no rule is conditional.
- `dropCovered_equivalent`: leaving out copies changes no decision.

Reading the text and the table above are ordinary code. They are tested against a **real kernel**: a program
writes random rule sets, loads them into Linux 6.12 with nft 1.1.3, sends packets, and notes which ones are
dropped. [`fixtures/nftables/kernel.json`](../fixtures/nftables/kernel.json) has the listings and answers for
120 rule sets and 180 packets each. The test imports every listing and checks that the policy can do what
the kernel did. The kernel runs in an emulator without a network;
[`core/Tests/kernel`](../core/Tests/kernel) has everything to repeat this with other rules.

These rule sets are at the hook `output` and contain only new connections. The other hooks, interfaces and the
effect of single expressions are tested with expected results written by hand.
