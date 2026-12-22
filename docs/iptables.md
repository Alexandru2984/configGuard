# Import from iptables

ConfigGuard reads the output of `iptables-save` (also with `-c`) and of `iptables -S`, and the same of
`ip6tables`, and turns one built-in chain into a policy in its own format. Paste the text into the editor of the website, send
it to [`POST /api/v1/imports/iptables`](api.md#importing-firewall-rules), or use the command line:

```sh
sudo iptables-save > rules.txt
configguard import-iptables rules.txt --chain INPUT --in eth0 > policy.json
configguard analyze policy.json
```

To see what a change does before applying it, import the old and the new rules with the same options and
[compare](policy-semantics.md#comparing-versions) the policies:

```sh
configguard compare policy-before.json policy-after.json
```

The importer never runs `iptables` and never looks at the machine it runs on. It reads text.

## IPv4 and IPv6

Linux filters the two families with separate rules, so a review of one says nothing about the other. A
text can contain the output of both commands, one after the other:

```sh
(sudo iptables-save; sudo ip6tables-save) > rules.txt
configguard import-iptables rules.txt --family ipv6 > policy.json
```

The first line of `iptables-save` names the command. Without such a line the rules tell the family, by
an address, `-p ipv6-icmp` or the answer of `REJECT`. If nothing does, both are possible, and IPv4 is
the default. `iptables -S` prints no such line, so do not join its output with that of `ip6tables -S`.

## What is analyzed

An iptables chain decides differently for different interfaces and connection states, which a policy
does not have. The import therefore answers a narrower question:

> What happens to the **first packet of a new connection** that takes this chain on these interfaces?

| Choice | Default |
|---|---|
| Family | IPv4 if the text has IPv4 rules |
| Chain: `INPUT`, `FORWARD` or `OUTPUT` | The first of them that has rules |
| Interface on which packets arrive | The first one in the rules whose name looks external (`eth…`, `en…`, `wl…`, `ww…`, `ppp…`, `bond…`, `venet…`), otherwise one that no rule names |
| Interface on which packets leave | For `OUTPUT` the same; for `FORWARD` the first other interface in the rules except `lo` |

A rule that has no effect for one choice can be essential for another. Do not remove a rule because one
report calls it unused; the reports repeat this warning.

The chosen values are part of the description of the policy and of the report. Repeat the import for
every combination that matters, for example once for the Internet and once for a VPN.

## Mapping

| iptables | Policy |
|---|---|
| Policy of the chain | `defaultAction` |
| `ACCEPT` | `allow` |
| `DROP`, `REJECT` | `deny` |
| `RETURN`, `-j CHAIN`, `-g CHAIN` | Followed. The rules of a called chain appear where it is called. |
| `-s`, `-d`, `--src-range`, `--dst-range` | `source`, `destination` |
| `-p` | `protocol`, by name or number |
| `--sport`, `--dport`, `multiport` with `--sports`, `--dports` | `sourcePorts`, `destinationPorts` for TCP and UDP |
| `! …` | The complement, which is exact |
| `-i`, `-o` | Decided by the chosen interfaces |
| `--state`, `--ctstate` | Decided for the state `NEW` |
| `--syn`, `--tcp-flags` | Decided for a packet with only SYN set |
| `-f` | Decided for a packet that is not a fragment |
| `--comment` | Kept in the description of the rule |
| `LOG`, `MARK` and other targets that do not decide, rules without a target | Left out |

A rule whose conditions are false for the chosen interfaces and new connections is left out, for
example `-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT`. The import lists these rules.

Rules are named after their chain and the position that `iptables -L --line-numbers` shows, such as
`INPUT-3`. If a rule appears more than once, because its chain is called more than once or because
the traffic that reaches it has several parts, the others are called `INPUT-3.2`, `INPUT-3.3` and so
on. The description contains the original text and the calls that lead to the rule.

### Conditions that cannot be expressed

All other conditions, such as `-m limit`, `-m recent`, `-m set`, `-m owner`, `--icmp-type`, `--icmpv6-type` or the
ports of SCTP, make a rule [conditional](policy-semantics.md#conditional-rules): it may or may not
apply. So does the target `NFQUEUE`, for which a program decides. After a `RETURN` with such a
condition, all later rules of the chain are conditional. The field `condition` of such a rule contains
the text of all conditions on which it depends.

Nothing is assumed about these conditions, so a rate-limited `ACCEPT` counts as open when the question
is what can get in, and as closed when the question is what is guaranteed to get in.

A chain with a long list of `RETURN` rules can also make later rules conditional although all
conditions are known. This happens when what is left of the traffic has more than 16 parts, or more
than 64 ranges in one field.

### Queries

For `INPUT` and `FORWARD` the policy asks which well-known services can be reached from public
addresses. "Public" means all IPv4 addresses except `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`,
`127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16` and `224.0.0.0/3`, or the IPv6
addresses `2000::/3`.

## What is not covered

- Packets of existing connections. A rule that accepts them is assumed to exist, not checked.
- The tables `nat`, `mangle`, `raw` and `security`. Addresses are those that the filter table sees,
  after destination NAT. For Docker this means container addresses and ports.
- Packets that connection tracking does not follow, above all IPv6 neighbor discovery. A firewall that
  drops by default must accept ICMPv6 types 133 to 136, or IPv6 stops working. The analysis does not
  check this.
- Native nftables rules, which have [their own import](nftables.md), and rules in the legacy tables when the text comes from the nft variant of
  iptables or the other way around.

## Rejected input

The importer does not guess. Lines, targets, protocols, addresses and ports that it does not
understand are errors with a line number, and nothing is imported. The limits are 262,144 bytes,
4096 visited rules (a rule counts once per call of its chain), 16 levels of calls and the
[limits of a policy](limitations.md#size-and-work), such as 1000 rules.

## How far this is verified

Turning chains into a rule list is proved correct in
[`ConfigGuard/Chain.lean`](../core/ConfigGuard/Chain.lean), for every behavior of the conditions that
cannot be expressed:

- `toRules_sound`: whatever the chain does with a packet, the rule list can do as well. If the analyzer
  finds that something is never allowed, the chain never allows it.
- `toRules_exact`: if no rule is conditional, the list and the chain agree on every packet.

Reading the text, deciding conditions for interfaces and states, and the table above are ordinary
code. They are tested with rule sets whose expected result was reviewed, and with random rule sets
that are compared packet by packet with a second implementation. See
[formal-verification.md](formal-verification.md).
