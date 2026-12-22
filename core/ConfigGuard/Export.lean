import ConfigGuard.Address
import ConfigGuard.Json
import ConfigGuard.Policy

/-!
# Policies as documents

The inverse of `ConfigGuard.Decode`, used by importers. Tests check that a document made here decodes
to the policy it was made from.
-/

namespace ConfigGuard.Export

private abbrev Fields := Array (String × Json)

/-- An address, a prefix or a range of one family. -/
private def block (f : Family) (i : Interval) : String :=
  let size := i.hi + 1 - i.lo
  if i.lo = i.hi then Address.render i.lo
  else if 2 ^ size.log2 = size ∧ (i.lo - f.first) % size = 0 then
    s!"{Address.render i.lo}/{f.bits - size.log2}"
  else s!"{Address.render i.lo}-{Address.render i.hi}"

/-- `any`, or one entry for each family. -/
private def addresses (fs : Families) (i : Interval) : List Json :=
  if i = fs.addresses then ["any"]
  else (fs.list.map fun f => (f, i.inter f.addresses)).filterMap fun (f, i) =>
    if i.nonempty then some (.str (block f i)) else none

private def number (i : Interval) : Json :=
  if i.lo = i.hi then i.lo else s!"{i.lo}-{i.hi}"

private def protocol (i : Interval) : Json :=
  if i = ⟨0, maxProtocol⟩ then "any"
  else if i = .single Protocol.tcp then "tcp"
  else if i = .single Protocol.udp then "udp"
  else if i = .single Protocol.icmp then "icmp"
  else if i = .single Protocol.icmpv6 then "icmpv6"
  else number i

private def oneOrMore : List Json → Json
  | [j] => j
  | js => .arr js.toArray

private def matcher (fs : Families) (zones : List Zone) (m : Matcher) : Fields :=
  let places (is : List Interval) : Json :=
    match zones.find? (·.addresses = is) with
    | some z => s!"zone:{z.name}"
    | none => oneOrMore (is.flatMap (addresses fs))
  let ports (key : String) (is : List Interval) : Fields :=
    if is = [⟨0, maxPort⟩] then #[] else #[(key, oneOrMore (is.map number))]
  #[("protocol", oneOrMore (m.protocols.map protocol)), ("source", places m.source),
    ("destination", places m.destination)] ++
    ports "sourcePorts" m.sourcePorts ++ ports "destinationPorts" m.destinationPorts

private def described (id description : String) : Fields :=
  if description.isEmpty then #[("id", id)] else #[("id", id), ("description", description)]

private def rule (fs : Families) (zones : List Zone) (r : Rule) : Json :=
  let action : Fields := #[("action", r.action.name)]
  let conditional : Fields := if r.conditional then #[("conditional", true)] else #[]
  let condition : Fields := if r.condition.isEmpty then #[] else #[("condition", r.condition)]
  .obj (described r.id r.description ++ action ++ conditional ++ condition ++ matcher fs zones r.matcher)

private def trust : Trust → String
  | .untrusted => "untrusted"
  | .restricted => "restricted"
  | .trusted => "trusted"

/-- The document of a policy. -/
def policy (p : Policy) : Json := .obj #[
  ("schemaVersion", .num 1),
  ("name", p.name),
  ("description", p.description),
  ("families", .ofList (fun f => .str f.key) p.families.list),
  ("partial", p.isPartial),
  ("defaultAction", p.defaultAction.name),
  ("zones", .ofList (fun z => .obj #[("name", z.name), ("trust", trust z.trust),
    ("addresses", oneOrMore (z.addresses.flatMap (addresses p.families)))]) p.zones),
  ("rules", .ofList (rule p.families p.zones) p.rules),
  ("invariants", .ofList (fun i =>
    let wanted : Fields := #[("expect", i.expect.name), ("severity", i.severity.name)]
    .obj (described i.id i.description ++ wanted ++ matcher p.families p.zones i.matcher)) p.invariants),
  ("queries", .ofList (fun q => .obj (described q.id q.description ++ matcher p.families p.zones q.matcher))
    p.queries)]

end ConfigGuard.Export
