# Limitations

## Model

Not supported in schema version 1:

- IPv6 extension headers. Only the protocol after them is modelled.
- Connection state, such as "established" or "related". The imports of [iptables](iptables.md) and
  [nftables](nftables.md) rules and [AWS security groups](aws-security-groups.md) look at new connections only.
- NAT, routing, network interfaces and traffic direction.
- ICMP types and codes, TCP flags, fragments, and protocols other than TCP, UDP and ICMP by name.
- Host names, users, applications and schedules.
- Import from firewall products other than iptables, nftables and AWS security groups. A mistake made while translating rules by hand is
  not detected.

## Meaning of a report

- A report is only about the address families that the policy names, by default IPv4. A firewall that
  also filters IPv6 needs both, in one policy or in two.
- A report is about the document, not about a device or a network.
- "Holds" means that the invariant holds for every packet of the model, given the evaluation order
  defined in [policy-semantics.md](policy-semantics.md).
- A comparison is about decisions for packets. It does not say whether a change is intended.
- Risk checks cover common mistakes only. A report without findings is not a security certification.

## Size and work

| Limit | Value |
|---|---|
| Document | 262,144 bytes |
| Two versions in one comparison request | 524,288 bytes |
| Nesting | 16 levels |
| Keys per object | 64 |
| Rules, zones, invariants, queries | 1000, 64, 64, 32 |
| Entries in one address or port list | 64 |
| Combinations (protocols × sources × destinations × ports) per condition | 1024 |
| Combinations of all rules together | 4096 |
| Work per analysis or comparison | 4,000,000 units |

A unit is roughly one operation on one box. Measured on the development server (10 virtual CPUs,
shared with other services, one run each): a policy with 1000 random rules needed 1.6 million units
and 0.9 seconds. Constructed worst cases reach the limit after 3 to 4 seconds, and
after 4 to 5 seconds with IPv6 addresses, which do not fit in a machine word. Whether a policy
reaches the limit depends more on how its rules overlap than on their number.

Every listed change costs 10,000 units, so a comparison lists at most 400. Comparing two versions with
1000 rules each needed 0.4 to 2 million units and less than half a second when little had changed.

## Service

- `Std.Http` is a young HTTP implementation and must stay behind a reverse proxy.
- An analysis cannot be interrupted once it runs; it ends within its work limit.
- Rate limits are per IPv4 address or IPv6 /64 network. Clients behind the same one share them.
- Saved reports have no access control beyond the secrecy of their link.
- The API image is built for x86-64 only.
