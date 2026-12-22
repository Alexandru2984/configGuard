# Import of AWS security groups

ConfigGuard reads the JSON output of `aws ec2 describe-security-groups` and turns the rules of the groups that
one resource has into a policy in its own format. Paste the text into the editor of the website, send it to
[`POST /api/v1/imports/aws-security-groups`](api.md#importing-firewall-rules), or use the command line:

```sh
aws ec2 describe-security-groups --output json > groups.json
configguard import-aws-security-groups groups.json --group sg-0b1f3a5c7d9e20002 > policy.json
configguard analyze policy.json
```

ConfigGuard never contacts AWS and needs no credentials. It reads text. The output can be too long for an
account with many groups. This command lists only the groups of one instance:

```sh
aws ec2 describe-security-groups --output json --group-ids $(aws ec2 describe-instances \
    --instance-ids i-0123456789abcdef0 --output text \
    --query 'Reservations[].Instances[].SecurityGroups[].GroupId')
```

## What is analyzed

The import answers a narrow question:

> Which **new connections** do these security groups allow to, or from, a resource that has **all of them
> and no others**?

| Choice | Default |
|---|---|
| Groups, `--group` once for each | The first one in the text that has rules for the direction |
| Direction: `inbound` or `outbound` | `inbound` |
| Family | IPv4 |

Choose all groups that the resource has. The rules of several groups add up: what one of them allows is
allowed, whatever the others say. Security groups are stateful, so replies are always let through and need no rule.

## Mapping

| Security group | Policy |
|---|---|
| No rule matches | `deny` |
| Each source or destination of a rule | One rule with the action `allow` |
| `IpProtocol` `-1` | Every protocol and port |
| `tcp`, `udp` with `FromPort` and `ToPort` | The protocol and `destinationPorts` |
| `icmp`, `icmpv6` with all types | The protocol |
| `icmp`, `icmpv6` with one type | The protocol; [conditional](policy-semantics.md#conditional-rules), because types are not modelled |
| Another protocol number | The protocol. AWS ignores its ports. |
| `CidrIp`, `CidrIpv6` | `source`, or `destination` for outbound rules |
| `UserIdGroupPairs` | Conditional: which addresses the members of the group have is not in the text |
| `PrefixListIds` | Conditional: which addresses the list has is not in the text |

Rules are named after their group and position, such as `web-3`. If two of the chosen groups have the same
name, the identifier of the group takes its place.

Security groups have no order. The policy lists the rules without conditions first, and among them those that
cover more traffic. This way, every rule that others make pointless is reported. The report says that such a rule comes
too late, and advises removing it. Look at the larger rule as well: a rule for one office that has no
effect often means that another rule opens the port to everyone.

### Members of other groups

A rule that names a security group is about the private addresses of its members. In IPv4, ConfigGuard takes
them to be outside of the public Internet: in 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 or
another special-purpose network. Such a rule therefore opens nothing to public addresses. **If your VPC uses a
public address block, or 198.18.0.0/15, the policy leaves out what its members may do.**

IPv6 addresses do not tell this, so in IPv6 such a rule can apply to any address, and the
answers about public addresses mention it.

## What is not covered

- Everything else that decides whether a connection works: network ACLs, route tables, public addresses,
  gateways, load balancers, AWS Network Firewall and the firewall of the operating system. "Allowed" means
  that the security groups do not stand in the way.
- Traffic that security groups never filter, such as DNS queries to the Amazon resolver, DHCP, instance
  metadata and the Amazon Time Sync Service.
- Connections that are already open, also after a change of the rules.
- Which resource has which groups, and whether a group is in use at all.
- The addresses behind groups and prefix lists.

## Rejected input

The importer does not guess. A protocol, prefix or range of ports that it does not understand, or an unknown field inside
of a rule, is an error with a line number, and nothing is imported. Only the rules of the chosen
groups and direction are read. Unknown fields of a group itself are ignored, because AWS adds
descriptive ones from time to time.

The text must be valid JSON with the field `SecurityGroups`, as the command prints it without `--query`. The
limits are 262,144 bytes, 16 groups at once and 1000 rules.

## How far this is verified

Proved in Lean:

- `SecurityGroups.allowing_iff`: the rules that are put together allow a packet exactly if at least one of
  them matches, in whatever order they are, and whatever the members of groups and prefix lists are.
- `Chain.toRules_sound` and `Chain.toRules_exact`: the policy allows whatever these rules allow, and agrees with
  them if no rule is conditional.

Reading the text and the table above are ordinary code. Random groups are written as JSON, imported and compared
packet by packet with a separate implementation of the AWS documentation. The answers of AWS itself have **not** been
compared, unlike those of the Linux kernel for [nftables](nftables.md#how-far-this-is-verified).

Sources: [security group rules](https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html),
[security groups](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html),
[IpPermission](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_IpPermission.html).
