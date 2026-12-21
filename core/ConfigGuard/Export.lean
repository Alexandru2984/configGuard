import ConfigGuard.IPv4
import ConfigGuard.Json
import ConfigGuard.Policy

/-!
# Policies as documents

The inverse of `ConfigGuard.Decode`, used by importers. Tests check that a document made here decodes
to the policy it was made from.
-/

namespace ConfigGuard.Export

private abbrev Fields := Array (String × Json)

/-- `any`, an address, a prefix or a range. -/
def address (i : Interval) : String :=
  let size := i.hi + 1 - i.lo
  if i = ⟨0, maxAddress⟩ then "any"
  else if i.lo = i.hi then IPv4.render i.lo
  else if 2 ^ size.log2 = size ∧ i.lo % size = 0 then s!"{IPv4.render i.lo}/{32 - size.log2}"
  else s!"{IPv4.render i.lo}-{IPv4.render i.hi}"

private def number (i : Interval) : Json :=
  if i.lo = i.hi then i.lo else s!"{i.lo}-{i.hi}"

private def protocol (i : Interval) : Json :=
  if i = ⟨0, maxProtocol⟩ then "any"
  else if i = .single Protocol.tcp then "tcp"
  else if i = .single Protocol.udp then "udp"
  else if i = .single Protocol.icmp then "icmp"
  else number i

private def oneOrMore : List Json → Json
  | [j] => j
  | js => .arr js.toArray

private def matcher (zones : List Zone) (m : Matcher) : Fields :=
  let addresses (is : List Interval) : Json :=
    match zones.find? (·.addresses = is) with
    | some z => s!"zone:{z.name}"
    | none => oneOrMore (is.map fun i => address i)
  let ports (key : String) (is : List Interval) : Fields :=
    if is = [⟨0, maxPort⟩] then #[] else #[(key, oneOrMore (is.map number))]
  #[("protocol", oneOrMore (m.protocols.map protocol)), ("source", addresses m.source),
    ("destination", addresses m.destination)] ++
    ports "sourcePorts" m.sourcePorts ++ ports "destinationPorts" m.destinationPorts

private def described (id description : String) : Fields :=
  if description.isEmpty then #[("id", id)] else #[("id", id), ("description", description)]

private def rule (zones : List Zone) (r : Rule) : Json :=
  let action : Fields := #[("action", r.action.name)]
  let conditional : Fields := if r.conditional then #[("conditional", true)] else #[]
  let condition : Fields := if r.condition.isEmpty then #[] else #[("condition", r.condition)]
  .obj (described r.id r.description ++ action ++ conditional ++ condition ++ matcher zones r.matcher)

private def trust : Trust → String
  | .untrusted => "untrusted"
  | .restricted => "restricted"
  | .trusted => "trusted"

/-- The document of a policy. -/
def policy (p : Policy) : Json := .obj #[
  ("schemaVersion", .num 1),
  ("name", p.name),
  ("description", p.description),
  ("partial", p.isPartial),
  ("defaultAction", p.defaultAction.name),
  ("zones", .ofList (fun z => .obj #[("name", z.name), ("trust", trust z.trust),
    ("addresses", oneOrMore (z.addresses.map fun i => address i))]) p.zones),
  ("rules", .ofList (rule p.zones) p.rules),
  ("invariants", .ofList (fun i =>
    let wanted : Fields := #[("expect", i.expect.name), ("severity", i.severity.name)]
    .obj (described i.id i.description ++ wanted ++ matcher p.zones i.matcher)) p.invariants),
  ("queries", .ofList (fun q => .obj (described q.id q.description ++ matcher p.zones q.matcher))
    p.queries)]

end ConfigGuard.Export
