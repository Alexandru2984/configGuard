import ConfigGuard.Import

/-!
# Import of AWS security groups

Reads the JSON output of `aws ec2 describe-security-groups` and turns the rules of the groups that a
resource has into a policy. `docs/aws-security-groups.md` documents the mapping.

Security groups only have rules that allow, and the rules of all groups of a resource add up.
`allowing_iff` proves that `allowing` puts them together this way, whatever their order. Reading the text is
ordinary code covered by tests.
-/

namespace ConfigGuard.SecurityGroups

open Import

/-- A rule of a group. All of them allow traffic. -/
structure Permission where
  condition : Condition
  id : String
  text : String
deriving Repr, Inhabited

/-- The rules of all groups that a resource has. -/
def allowing : List Permission → Chain
  | [] => .done
  | r :: rules => .decide r.condition .allow r.id r.text (allowing rules)

/-- A packet is allowed exactly if a rule matches it. -/
theorem allowing_iff (w : World) (rules : List Permission) (p : Packet) :
    ((allowing rules).run w p).getD .deny = .allow ↔ ∃ r ∈ rules, r.condition.holds w p = true := by
  induction rules with
  | nil => simp [allowing, Chain.run]
  | cons r rules ih =>
    simp only [allowing, Chain.run, List.mem_cons, exists_eq_or_imp, ← ih]
    split <;> simp_all

/-! ## Positions in the text -/

/-- The line of every string in a valid JSON text. -/
private def stringLines (text : String) : Array Nat := Id.run do
  let mut out := #[]
  let mut line := 1
  let mut inside := false
  let mut escaped := false
  for c in text.toList do
    if inside then
      if escaped then escaped := false
      else if c == '\\' then escaped := true
      else if c == '"' then inside := false
    else if c == '"' then
      out := out.push line
      inside := true
    else if c == '\n' then line := line + 1
  return out

/-- The fields that tell objects apart for a reader. -/
private def anchors : List String := ["CidrIp", "CidrIpv6", "PrefixListId", "GroupId", "IpProtocol"]

/--
Adds to every object the line of its most telling field, as a field without a name in front of the others.
The state counts the strings so far.
-/
private partial def located (lines : Array Nat) : Json → StateM Nat Json
  | .str s => do modify (· + 1); return .str s
  | .arr items => return .arr (← items.mapM (located lines))
  | .obj fields => do
    let mut line := lines.getD (← get) 0
    let mut out := #[]
    for (key, value) in fields do
      if anchors.contains key then line := lines.getD (← get) line
      modify (· + 1)
      out := out.push (key, ← located lines value)
    return .obj (#[("", .num line)] ++ out)
  | j => return j

private def lineOf (j : Json) : Nat :=
  match j.field? "" with
  | some (.num n) => n.toNat
  | _ => 0

/-! ## Fields -/

private abbrev Read := Except Issue

private def fail {α : Type} (place : Json) (code message : String) : Read α :=
  throw (problem (lineOf place) code message)

/-- A field that has to be there. -/
private def text (j : Json) (key : String) : Read String :=
  match j.field? key with
  | some (.str s) => return s
  | _ => fail j "invalid_rule" s!"Expected a text in the field '{key}'."

private def number (j : Json) (key : String) : Read (Option Int) :=
  match j.field? key with
  | none => return none
  | some (.num n) => return some n
  | _ => fail j "invalid_rule" s!"Expected a number in the field '{key}'."

/-- The objects in a list. A field that is unknown here could change what a rule means. -/
private def objects (j : Json) (key : String) (known : List String) : Read (List Json) := do
  match j.field? key with
  | none => return []
  | some (.arr items) =>
    for item in items do
      let .obj fields := item | fail j "invalid_rule" s!"Expected objects in the field '{key}'."
      for (name, _) in fields.toList.drop 1 do
        unless known.contains name do
          fail item "invalid_rule" s!"The field {quote name} is not known in '{key}'."
    return items.toList
  | _ => fail j "invalid_rule" s!"Expected a list in the field '{key}'."

/-! ## Rules -/

/-- The part of a rule that is outside the model, if there is one, and the rest as intervals. -/
private structure Part where
  text : String
  protocols : List Interval := []
  ports : List Interval := everyPort
  addresses : List Interval := []
  unknown : Option String := none

/-- Protocol and ports of a rule. ICMP types are outside the model. -/
private def traffic (j : Json) : Read Part := do
  let name ← text j "IpProtocol"
  if name == "-1" then return { text := "all traffic", protocols := [⟨0, maxProtocol⟩] }
  let names := [("tcp", Protocol.tcp), ("udp", Protocol.udp), ("icmp", Protocol.icmp),
    ("icmpv6", Protocol.icmpv6)]
  let some protocol := ((names.lookup name).or (parseDecimal 3 name)).filter (· ≤ maxProtocol)
    | fail j "invalid_rule" s!"{quote name} is not a protocol of a security group."
  let first ← number j "FromPort"
  let last ← number j "ToPort"
  let name := ((names.find? (·.2 = protocol)).map (·.1)).getD s!"protocol {protocol}"
  let part : Part := { text := name, protocols := [.single protocol] }
  if protocol = Protocol.tcp || protocol = Protocol.udp then
    let some (lo, hi) := first.bind fun lo => last.map (lo, ·)
      | fail j "invalid_rule" s!"Rules for {name} need the fields 'FromPort' and 'ToPort'."
    unless 0 ≤ lo && lo ≤ hi && hi ≤ maxPort do
      fail j "invalid_rule" s!"{lo} to {hi} is not a range of ports."
    let range := if lo = hi then s!"{lo}" else if lo = 0 && hi = maxPort then "all ports" else s!"{lo}-{hi}"
    return { part with text := s!"{name} {range}", ports := [⟨lo.toNat, hi.toNat⟩] }
  if protocol = Protocol.icmp || protocol = Protocol.icmpv6 then
    -- Only ICMPv6 rules can come without a type.
    match first, last with
    | some (-1), some (-1) => return part
    | some type, some code =>
      unless 0 ≤ type && type ≤ 255 && -1 ≤ code && code ≤ 255 do
        fail j "invalid_rule" s!"{type} and {code} are not an ICMP type and code."
      let text := s!"{name} type {type}" ++ if code = -1 then "" else s!" code {code}"
      return { part with text, unknown := some text }
    | none, none =>
      if protocol = Protocol.icmpv6 then return part
      fail j "invalid_rule" "Rules for icmp need the fields 'FromPort' and 'ToPort'."
    | _, _ => fail j "invalid_rule" "An ICMP type and code only occur together."
  -- For other protocols, AWS ignores the ports.
  return part

/--
The addresses that members of a group can have. Rules mean their private addresses, which in IPv4 are taken
to be outside of the public Internet. In IPv6 nothing tells them from others.
-/
private def memberAddresses : Family → List Interval
  | .ipv4 => minusUnion [Family.ipv4.addresses] (publicAddresses .ipv4)
  | .ipv6 => [Family.ipv6.addresses]

/-- The sources, or for outbound rules the destinations, of a rule. Without addresses, a part is about the
other family. -/
private def peers (family : Family) (groups : List Group) (j : Json) : Read (List (Json × Part)) := do
  let block (key : String) (f : Family) (item : Json) : Read (Json × Part) := do
    let s ← text item key
    let some c := (Prefix.parse s).filter (·.family = f)
      | fail item "invalid_rule" s!"{quote s} is not an {f.name} prefix."
    return (item, { text := s, addresses := if f = family then [c.toInterval] else [] })
  let v4 ← (← objects j "IpRanges" ["CidrIp", "Description"]).mapM (block "CidrIp" .ipv4)
  let v6 ← (← objects j "Ipv6Ranges" ["CidrIpv6", "Description"]).mapM (block "CidrIpv6" .ipv6)
  let lists ← (← objects j "PrefixListIds" ["PrefixListId", "Description"]).mapM fun item => do
    let id ← text item "PrefixListId"
    return (item, { text := id, addresses := [family.addresses], unknown := some id : Part })
  let members ← (← objects j "UserIdGroupPairs" ["GroupId", "GroupName", "UserId", "VpcId",
      "VpcPeeringConnectionId", "PeeringStatus", "Description"]).mapM fun item => do
    let id ← text item "GroupId"
    let name := ((groups.find? (·.id == id)).map fun g => s!" ({shorten 40 g.name})").getD ""
    return (item, { text := id ++ name, addresses := memberAddresses family, unknown := some id : Part })
  return v4 ++ v6 ++ lists ++ members

/-- How many packets a condition covers. A condition that covers another one is not smaller. -/
private def size (m : Matcher) : Nat :=
  [m.protocols, m.source, m.destination, m.sourcePorts, m.destinationPorts].foldl (init := 1)
    fun n is => n * (is.map fun i => i.hi + 1 - i.lo).sum

/-! ## Groups -/

/-- The groups of the text, with their JSON. -/
private def readGroups (document : Json) : Read (List (Group × Json)) := do
  let some (.arr items) := document.field? "SecurityGroups"
    | throw { kind := .semantic, code := "no_security_groups"
              message := "Expected the JSON output of 'aws ec2 describe-security-groups'." }
  if items.isEmpty then
    throw { kind := .semantic, code := "no_security_groups"
            message := "The list of security groups is empty." }
  let mut seen : Std.HashSet String := {}
  let mut out := #[]
  for item in items do
    let some (.str id) := item.field? "GroupId"
      | fail item "invalid_group" "Expected a text in the field 'GroupId'."
    let some (.str name) := item.field? "GroupName"
      | fail item "invalid_group" "Expected a text in the field 'GroupName'."
    if id.isEmpty || id.length > Limits.idLength then
      fail item "invalid_group" s!"{quote id} is not the identifier of a group."
    if seen.contains id then fail item "invalid_group" s!"The group {quote id} is there twice."
    seen := seen.insert id
    out := out.push ({ id := printable id, name := printable name : Group }, item)
  return out.toList

/-- Most security groups that AWS allows for a network interface. -/
def maxGroups : Nat := 16

/-- Which list of rules a direction means. -/
private def directions : List (String × String) :=
  [("inbound", "IpPermissions"), ("outbound", "IpPermissionsEgress")]

private def hasRules (key : String) (group : Json) : Bool :=
  match group.field? key with
  | some (.arr items) => !items.isEmpty
  | _ => false

/-- Imports the rules that a resource with the chosen groups has for one direction. -/
def read (text : String) (selection : Selection := {}) : Except (Array Issue) Imported := do
  let document ← readJson text.toUTF8
  Except.mapError (#[·]) do
    let document := ((located (stringLines text) document).run 0).1
    let all ← readGroups document
    let groups := all.map (·.1)
    let family := selection.family.getD .ipv4
    let chain := selection.chain.getD "inbound"
    let some key := directions.lookup chain
      | throw { kind := .semantic, code := "unknown_chain"
                message := s!"{quote chain} is neither inbound nor outbound." }
    let wanted := if selection.groups.isEmpty then
        ((all.find? (hasRules key ·.2)).or all.head?).toList.map (·.1.id)
      else selection.groups.eraseDups
    if wanted.length > maxGroups then
      throw { kind := .semantic, code := "too_many_groups"
              message := s!"A resource has at most {maxGroups} security groups." }
    let chosen ← wanted.mapM fun id => match all.find? (·.1.id == id) with
      | some g => return g
      | none => throw { kind := .semantic, code := "unknown_group"
                        message := s!"The text has no security group {quote id}." }
    -- Names are only unique within a VPC.
    let labels := chosen.map (label ·.1.name)
    let labels := if labels.eraseDups.length = labels.length && labels.all (!·.isEmpty) then labels
      else chosen.map (label ·.1.id)
    let mut state : Build := {}
    let mut rules : Array Permission := #[]
    let mut members := false
    for ((group, json), label) in chosen.zip labels do
      if (json.field? key).isNone then
        fail json "invalid_group" s!"The group {quote group.id} has no field '{key}'."
      let mut position := 0
      for permission in ← objects json key ["IpProtocol", "FromPort", "ToPort", "IpRanges", "Ipv6Ranges",
          "PrefixListIds", "UserIdGroupPairs"] do
        let traffic ← traffic permission
        for (item, peer) in ← peers family groups permission do
          position := position + 1
          let id := s!"{label}-{position}"
          if peer.addresses.isEmpty then
            state := { state with skipped := state.skipped.insert (lineOf item) .family }
            continue
          let unknown := [traffic.unknown, peer.unknown].filterMap (·)
          let matcher := { Matcher.everything family.only with
            protocols := traffic.protocols, destinationPorts := traffic.ports }
          let note := match item.field? "Description" with
            | some (.str s) => if s.isEmpty then "" else s!": {s}"
            | _ => ""
          let preposition := if chain == "inbound" then "from" else "to"
          members := members || (item.field? "GroupId").isSome
          state := { state with lines := state.lines.insert id (lineOf item) }
          rules := rules.push {
            id, text := describe s!"{traffic.text} {preposition} {peer.text}{note}" []
            condition := {
              matcher := if chain == "inbound" then { matcher with source := peer.addresses }
                else { matcher with destination := peer.addresses }
              text := printable (", ".intercalate unknown)
              unknown := if unknown.isEmpty then none else some rules.size } }
    if rules.size > Limits.rules then
      throw { kind := .semantic, code := "too_complex"
              message := s!"The groups have {rules.size} rules for {family.name}; at most {Limits.rules} \
                are allowed." }
    -- Their order has no meaning. This one makes every rule that others cover come after them.
    let (certain, conditional) := (rules.toList.map fun r => (size r.condition.matcher, r)).mergeSort
      (·.1 ≥ ·.1) |>.map (·.2) |>.partition (·.condition.unknown.isNone)
    let names := (chosen.take 3).map fun (g, _) => s!"{shorten 40 g.name} ({g.id})"
    let names := if chosen.length > 3 then names ++ [s!"{chosen.length - 3} more"] else names
    let title := " + ".intercalate (chosen.map (·.1.name))
    assemble {
      format := .securityGroups, families := [.ipv4, .ipv6], family, chains := directions.map (·.1), chain
      direction := if chain == "inbound" then .arriving else .leaving
      groups := chosen.map (·.1.id), availableGroups := groups
      name := s!"{shorten 100 title} {chain}"
      scope := s!"New {family.name} connections {if chain == "inbound" then "to" else "from"} a resource \
        in AWS."
      origin := s!"the {chain} rules of the security {if chosen.length = 1 then "group" else "groups"} \
        {", ".intercalate names}{if chosen.length = 1 then "" else ", which add up"}" ++
        if members && family = .ipv4 then ". Members of groups are taken to have private addresses" else ""
      } (allowing (certain ++ conditional)) .deny state

end ConfigGuard.SecurityGroups
