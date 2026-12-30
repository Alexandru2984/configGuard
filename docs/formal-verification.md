# Formal verification

The analysis engine is written in Lean 4, and its decisions about packets are proved correct with
respect to the semantics in [policy-semantics.md](policy-semantics.md). This page says exactly what
is proved, what is only tested, and what is assumed.

## Proved

All theorems are in `core/ConfigGuard`. They hold for every policy and every packet, not for a tested
range.

| Property | Theorem | File |
|---|---|---|
| The evaluator computes exactly the first-match specification | `evaluate_eq_iff` | `Eval.lean` |
| Every packet gets a decision, and only one | `firstMatch_total`, `firstMatch_deterministic` | `Eval.lean` |
| If no rule matches, the default action applies | `evaluate_of_no_match` | `Eval.lean` |
| An action that a packet can get when some conditional rules apply is found by looking at one possibility | `favoring_complete` | `Eval.lean` |
| Ordering by priority keeps all rules and sorts them | `orderByPriority_perm`, `orderByPriority_sorted` | `Policy.lean` |
| A prefix contains the addresses that agree on its leading bits, and no others; none is of the other family | `Prefix.mem_toInterval_iff_bits`, `Prefix.mem_family` | `Address.lean` |
| A decimal number is read exactly if it has no sign, space or leading zero, and it gets the value that is printed this way | `parseDecimal_eq_some` | `Number.lean` |
| An IPv4 address is read exactly if it is written as four decimal numbers up to 255 with dots | `IPv4.parse_eq_some` | `AddressText.lean` |
| An IPv6 address is read exactly if it has one of the notations of RFC 4291, and as the address it denotes | `IPv6.parse_eq_some` | `AddressText.lean` |
| A prefix is read exactly if it is an address, or an address, a slash and a length that its family allows; it stays within its family | `Prefix.parse_eq_some`, `Prefix.parse_mem_family` | `AddressText.lean` |
| A range is read exactly if it is two addresses of one family with a dash between them | `Address.parseRange_eq_some` | `AddressText.lean` |
| An address that ConfigGuard prints reads back as the same address | `Address.parse_render` | `AddressText.lean` |
| The packets that the search looks at are all packets with valid fields and two addresses of one family | `mem_allPackets` | `Model.lean` |
| Cutting one box out of another is exact | `Box.mem_diff` | `Box.lean` |
| A reported example packet is well-formed, matches the condition and gets the reported action | `findPacket_found` | `Search.lean` |
| If no example is reported, every matching packet gets the other action | `findPacket_absent` | `Search.lean` |
| Skipping rules that cannot match changes nothing | `evaluate_relevant` | `Search.lean` |
| A rule reported as unused is matched entirely by earlier rules | `covered_yes` | `Prune.lean` |
| A rule reported as used decides at least one packet | `covered_no` | `Prune.lean` |
| Whatever a chain with calls, returns and unknown conditions does with a packet, the rule list made from it can do as well | `Chain.toRules_sound` | `Chain.lean` |
| Without conditional rules, the list and the chain agree on every packet | `Chain.toRules_exact` | `Chain.lean` |
| The chain made from several ones allows a packet exactly if all of them do | `Chain.all_allows` | `Chain.lean` |
| The rules of AWS security groups are put together so that a packet is allowed exactly if one of them matches | `SecurityGroups.allowing_iff` | `SecurityGroups.lean` |
| Leaving out covered rules of an import changes no decision, whichever conditional rules apply | `dropCovered_equivalent` | `Prune.lean` |
| A listed change between two versions is real: under some conditions, the two rules decide its packet with different actions | `comparePolicies_sound` | `Compare.lean` |
| A complete comparison lists every pair of rules that decide some packet differently under some conditions | `comparePolicies_complete` | `Compare.lean` |
| If a complete comparison lists nothing, the versions decide every packet of their families alike | `comparePolicies_same` | `Compare.lean` |
| A change marked as certain happens under all conditions | `Change.certain_sound` | `Compare.lean` |
| Removing all unused and redundant rules together changes no decision | `prune_equivalent` | `Prune.lean` |

`findPacket` answers invariants, queries and the zone checks. Its two theorems are what makes
"holds" and "violated" trustworthy: the first is soundness of counterexamples, the second is
completeness of the search.

Every bounded computation has a third outcome, *exhausted*. The theorems say nothing about it, and
the report shows it as inconclusive.

### How it works

A condition is a finite union of five-dimensional boxes, one interval per packet field. The search
follows the rule list and keeps the exact region of packets that are still undecided, cutting
matched boxes out of it. No addresses or ports are enumerated, so a `/0` costs as much as a `/32`.

All addresses are numbers on one line, first those of IPv4 and then those of IPv6. This way one interval
type is enough, and the proofs about rules, search and comparison are the same for both families.

### Reading addresses

"Read exactly if" goes both ways: a text that is not a notation of an address is rejected, and every
notation is accepted and gives the address that was written. For IPv6, `IPv6.Written` in
`AddressText.lean` defines the notations without mentioning the reader: groups of one to four digits in
either case, `::` once for one or more groups of zeros, and an IPv4 address in place of the last two
groups. IPv4 addresses and numbers have only one notation, so there the definition is the printed form.

### Axioms

`core/Tests/Axioms.lean` runs with every build. It fails if any theorem of the engine depends on
something other than Lean's standard axioms `propext`, `Classical.choice` and `Quot.sound`. This
rules out `sorry`, `native_decide` and axioms added by mistake. The engine imports only Lean's own
library, not Mathlib.

## Tested, not proved

- **Reading JSON and decoding it into a policy** (`Json.lean`, `Decode.lean`). A mistake here would
  make the analyzer reason correctly about the wrong policy. Only the reading of numbers, addresses,
  prefixes and ranges is proved, not which field they are taken from and what the decoder makes of them.
  This includes that `any` and all listed addresses stay within the families of the policy. There are tests
  for every rejection code, for boundary values and for hand-computed evaluations.
- **Reading iptables rules** (`Iptables.lean`): the text, the conditions that depend on interfaces and
  connection states, and the meaning of each option. [iptables.md](iptables.md) documents them. Random
  rule sets are written as text, imported and compared packet by packet with an interpreter that
  follows the calls and shares no code with the importer. The documents that the importer writes
  (`Export.lean`) are decoded again and compared.
- **Reading nftables rules** (`Nftables.lean`): the same for the output of `nft`.
  [nftables.md](nftables.md) documents it. The judge is a real kernel: a fixture contains random rule sets and
  which packets Linux dropped under them, and the imported policies must agree. This covers new
  connections at the hook `output`; other hooks and interfaces are tested with results written by hand.
- **Reading AWS security groups** (`SecurityGroups.lean`): the fields, the meaning of protocols and ports, and which
  addresses members of a group can have. [aws-security-groups.md](aws-security-groups.md) documents them.
  Random groups are compared with a separate implementation of the AWS documentation, not with AWS itself.
- **Turning results into findings** (`Analyze.lean`): which code, class, severity and text belong to
  a result, and which rules are listed.
- **Additional imports and regression suite orchestration.** The UFW, firewalld and Azure NSG
  readers and the suite pass/fail wrapper are tested. The underlying packet analysis and
  comparison retain the proved semantics.
- **JSON output, the web service, storage and the user interface.**
- **Performance.** The work limit bounds the number of steps, not the time.
- **Comparing imported rules.** The comparison of the two rule lists is proved. That the
  conditions of both are identified correctly is tested: random pairs of rule sets are compared packet
  by packet with the same interpreter.

The proved functions are tested as well. Random policies are compared with an independent exhaustive
evaluation: within a cell bounded by the interval ends of all conditions every packet behaves the
same, so checking one packet per cell is complete. These tests would notice, for example, a wrong
specification or a compiler error.

## Assumed

- Lean's kernel accepts only valid proofs, and its compiler and runtime execute the definitions
  faithfully. Proofs are about definitions; the server runs compiled code.
- GMP, which Lean uses for numbers that do not fit in a machine word, computes correctly. IPv6
  addresses are such numbers; IPv4 addresses and ports are not.
- The specification describes the firewall you care about. No theorem can establish that.

`core/native/pg.c` and `libpq` are outside of the proofs. They run in the same process, so a memory
error there could affect anything. The bridge is small, holds no logic and is only used to store and
read finished reports.
