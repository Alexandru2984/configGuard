import ConfigGuard.Import

/-! Conservative readers for offline UFW status, firewalld zone exports and Azure NSG JSON.
Each reader describes a selected family/direction only; unsupported effects are rejected. -/
namespace ConfigGuard.OtherFirewalls
open Import

private def fail {α : Type} (line : Nat) (message : String) : Except (Array Issue) α :=
  .error #[Import.problem line "invalid_rule" message]

private def words (s : String) : List String :=
  ((s.map fun c => if c == '\t' then ' ' else c).splitOn " ").filter (!·.isEmpty)

private def trim (s : String) : String := s.trimAscii.toString

private def field (value : String) : Json := .str value
private def oneOrMore (items : List Json) : Json :=
  match items with | [x] => x | _ => .arr items.toArray

private def fromRules (format : Format) (name description chain : String) (family : Family)
    (families : List Family) (chains : List String) (defaultAction : Action)
    (entries : List (Nat × Json)) (skipped : List (Nat × Skip) := []) : Except (Array Issue) Imported := do
  let j := Json.obj #[("schemaVersion", .num 1), ("name", .str name), ("description", .str description),
    ("families", .str family.key), ("partial", .bool true), ("defaultAction", .str defaultAction.name),
    ("rules", .arr ((entries.map (·.2)).toArray))]
  let policy ← decodePolicy j
  let policy := if chain == "output" || chain == "outbound" then policy else
    { policy with
      zones := [{ name := "public", trust := .untrusted, addresses := publicAddresses family }]
      queries := serviceQueries family }
  discard <| decodePolicy (Export.policy policy)
  return { format := format, families := families, family := family, chains := chains, chain := chain
           interfaces := [], input := "", output := "", groups := [], availableGroups := []
           policy := policy, lines := entries.map (·.1), skipped := skipped }

private def action (s : String) : Option Action :=
  if ["allow", "accept", "limit"].contains s.toLower then some .allow
  else if ["deny", "drop", "reject"].contains s.toLower then some .deny else none

private def select (selection : Selection) (default' : String) (choices : List String) : Except (Array Issue) String := do
  let chain := selection.chain.getD default'
  if !choices.contains chain then fail 1 "Unsupported direction or chain."
  else if selection.input.any (!·.isEmpty) || selection.output.any (!·.isEmpty) || !selection.groups.isEmpty then
    fail 1 "This export does not support interface or group selection."
  else return chain

private def portValue (s : String) : Option Json :=
  if let some n := s.toNat? then
    if n ≤ maxPort then some (.num n) else none
  else match s.replace ":" "-" |>.splitOn "-" with
    | [a,b] => match a.toNat?, b.toNat? with
      | some x, some y => if x ≤ y && y ≤ maxPort then some (.str s!"{x}-{y}") else none
      | _, _ => none
    | _ => none

private def portProtocol (s : String) : Option (Json × String) :=
  match s.splitOn "/" with
  | [p, proto] => if ["tcp","udp"].contains proto then (portValue p).map (·,proto) else none
  | [p] => (portValue p).map (·,"both")
  | _ => none

private def protocols (s : String) : Json :=
  if s == "both" then .arr #["tcp","udp"] else .str s

private structure Endpoint where
  address : String := "any"
  port : Option (Json × String) := none
  ipv6 : Bool := false
  ipv4 : Bool := false

private def endpoint (line : Nat) (words' : List String) : Except (Array Issue) Endpoint := do
  let mut out : Endpoint := {}
  let mut addressSeen := false
  for word in words' do
    if word == "(v6)" then out := {out with ipv6 := true}
    else if let some p := portProtocol word then
      if out.port.isSome then return ← fail line "Multiple port specifications are unsupported."
      out := {out with port := some p}
    else
      if addressSeen then return ← fail line "Unsupported endpoint, interface or application profile."
      addressSeen := true
      if word == "Anywhere" then pure ()
      else
        let family := (Prefix.parse word).map (·.family)
        let some family := family | return ← fail line "Expected an explicit address, prefix, port or Anywhere."
        out := {out with address := word, ipv6 := out.ipv6 || family == .ipv6, ipv4 := family == .ipv4}
  if out.ipv6 && out.ipv4 then fail line "Mixed address families." else return out

private def ufwDefault (text : String) (chain : String) : Option Action :=
  let label := if chain == "input" then "(incoming)" else "(outgoing)"
  ((text.splitOn ",").map trim).findSome? fun part =>
    match words part with | [a, b] => if b == label then action a else none | _ => none

/-- `ufw status verbose`, English output; only user rules and declared default are modeled. -/
def ufw : Reader := fun text selection => do
  (Import.checkSize text).mapError (#[·])
  let chain ← select selection "input" ["input", "output"]
  let family := selection.family.getD .ipv4
  let lines := (text.splitOn "\n").map trim
  if lines.length > maxVisited then return ← fail 1 "Too many UFW status lines."
  unless lines.contains "Status: active" do throw (#[Import.problem 1 "invalid_rules" "Expected active UFW status verbose output."])
  let some defaultLine := lines.find? (·.startsWith "Default: ") | fail 1 "The verbose default policy is required."
  let some defaultAction := ufwDefault (defaultLine.drop 9).toString chain | fail 1 "Unknown UFW default action."
  let mut entries := []
  let mut skipped := []
  let mut hasV6 := false
  let mut inTable := false
  for (line, i) in lines.zipIdx do
    let n := i + 1
    let content := trim ((line.splitOn "#").headD "")
    if content.isEmpty then continue
    if !inTable then
      if (words content) == ["To", "Action", "From"] then inTable := true
      else unless ["Status:", "Logging:", "Default:", "New profiles:"].any (content.startsWith ·) do
        throw (#[Import.problem n "invalid_rules" "Unknown UFW status header."])
      continue
    if content.startsWith "--" then continue
    let tokens := words content
    let some actionIndex := tokens.findIdx? (fun w => ["ALLOW", "DENY", "REJECT", "LIMIT"].contains w) | fail n "Unsupported UFW rule action."
    let (toWords, rest) := tokens.splitAt actionIndex
    let a :: direction :: fromWords := rest | fail n "Missing UFW rule direction."
    unless ["IN", "OUT", "FWD"].contains direction do throw (#[Import.problem n "invalid_rule" "Unsupported UFW rule direction."])
    if toWords.isEmpty || fromWords.isEmpty then throw (#[Import.problem n "invalid_rule" "Missing rule endpoint."])
    let source ← endpoint n fromWords
    let destination ← endpoint n toWords
    let v6 := source.ipv6 || destination.ipv6
    if v6 && (source.ipv4 || destination.ipv4) then throw (#[Import.problem n "invalid_rule" "Mixed address families."])
    hasV6 := hasV6 || v6
    if (if v6 then Family.ipv6 else .ipv4) != family then skipped := skipped ++ [(n,.family)]; continue
    if direction != (if chain == "input" then "IN" else "OUT") then skipped := skipped ++ [(n,.interface)]; continue
    let sp := (source.port.map (·.2)).getD "both"
    let dp := (destination.port.map (·.2)).getD "both"
    if sp != "both" && dp != "both" && sp != dp then throw (#[Import.problem n "invalid_rule" "Incompatible port protocols."])
    let protocol := if source.port.isNone && destination.port.isNone then .str "any" else protocols (if sp != "both" then sp else dp)
    let mut fields : Array (String × Json) := #[("id", .str s!"ufw-{n}"), ("description", .str (Import.describe content [])),
      ("action", .str ((action a).getD .deny).name), ("protocol", protocol), ("source", .str source.address), ("destination", .str destination.address)]
    if let some (port, _) := source.port then fields := fields.push ("sourcePorts", port)
    if let some (port, _) := destination.port then fields := fields.push ("destinationPorts", port)
    if a == "LIMIT" then fields := fields ++ #[("conditional", .bool true),("condition", .str (Import.shortenCondition ("UFW rate limit: " ++ content)))]
    entries := entries ++ [(n,.obj fields)]
  if !inTable && lines.any (fun l => l.startsWith "--") then throw (#[Import.problem 1 "invalid_rules" "Malformed UFW rule table."])
  if family == .ipv6 && !hasV6 then throw (#[Import.problem 1 "invalid_rules" "No IPv6 rules establish an IPv6 UFW scope."])
  fromRules .ufw "UFW user rules" "New connections in the selected UFW direction. User rules and declared default only; system before/after rules, application profiles, NAT and forwarding are outside scope." chain family
    (if hasV6 then [.ipv4,.ipv6] else [.ipv4]) ["input","output"] defaultAction entries skipped

private def fireRule (line : Nat) (name : String) (proto : Json) (ports : Array (String × Json)) (condition : Option String := none) : Nat × Json :=
  let base : Array (String × Json) := #[("id", .str name),("action", .str "allow"),("protocol", proto), ("source", .str "any"),("destination", .str "any")]
  (line, .obj (base ++ ports ++ (match condition with | none => #[] | some c => #[("conditional", .bool true),("condition", .str c)])))

/-- `firewall-cmd --list-all --zone=NAME`; chosen zone ingress, explicit ports/protocols.
Named services remain conditional because their definitions can be overridden. -/
def firewalld : Reader := fun text selection => do
  (Import.checkSize text).mapError (#[·])
  let chain ← select selection "input" ["input"]
  let family := selection.family.getD .ipv4
  let lines := ((text.splitOn "\n").map trim).zipIdx |>.filter (fun (line, _) => !line.isEmpty)
  let (name, _) :: rest := lines | fail 1 "Expected one firewalld zone export."
  if lines.length > maxVisited then return ← fail 1 "Too many firewalld lines."
  let mut target : Option String := none
  let mut seen : List String := []
  let mut entries : List (Nat × Json) := []
  for (line,i) in rest do
    let n := i+1
    let parts := line.splitOn ":"
    let key := trim (parts.headD "")
    let value := trim (":".intercalate (parts.drop 1))
    if seen.contains key || parts.length < 2 then throw (#[Import.problem n "invalid_rule" "Expected a single zone and unique fields."])
    seen := key :: seen
    if ["services", "ports", "source-ports", "protocols"].contains key &&
        (words value).length + entries.length > Limits.rules then
      return ← fail n "Too many firewalld rules."
    match key with
    | "target" => target := some value
    | "interfaces" | "sources" | "ingress-priority" | "egress-priority" | "forward" => pure ()
    | "masquerade" => if value != "no" then throw (#[Import.problem n "invalid_rule" "Masquerading is outside the importer scope."])
    | "icmp-block-inversion" => if value != "no" then throw (#[Import.problem n "invalid_rule" "ICMP block inversion is unsupported."])
    | "forward-ports" | "icmp-blocks" | "rich rules" => unless value.isEmpty do throw (#[Import.problem n "invalid_rule" "Rich rules, ICMP blocks and forwarding effects are unsupported."])
    | "services" =>
      for s in words value do
        entries := entries ++ [fireRule n s!"service-{entries.length+1}" "any" #[] (some (Import.shortenCondition s!"Unresolved firewalld service definition: {s}"))]
    | "ports" | "source-ports" =>
      for s in words value do
        let some (p,proto) := portProtocol s | return ← fail n "Expected a numeric port/protocol or range/protocol."
        if proto == "both" then return ← fail n "Explicit protocol is required."
        entries := entries ++ [fireRule n s!"port-{entries.length+1}" (protocols proto) #[(if key == "ports" then "destinationPorts" else "sourcePorts",p)]]
    | "protocols" =>
      for s in words value do
        let some proto := s.toNat? <|> (protocolNumbers.lookup s) | return ← fail n "Unrecognized protocol."
        entries := entries ++ [fireRule n s!"protocol-{entries.length+1}" (.num proto) #[]]
    | _ => throw (#[Import.problem n "invalid_rule" "Unknown firewalld field."])
  unless ["target", "services", "ports", "protocols", "source-ports", "icmp-blocks", "icmp-block-inversion", "rich rules", "masquerade", "forward-ports"].all seen.contains do
    throw (#[Import.problem 1 "invalid_rules" "Incomplete firewalld zone export."])
  let some selectedTarget := target | fail 1 "Zone target is required."
  let defaultAction ← if selectedTarget == "default" then do
    entries := entries ++ [fireRule 1 "default-icmp" (if family == .ipv4 then "icmp" else "icmpv6") #[]]
    pure .deny
  else match action selectedTarget with | some a => pure a | none => fail 1 "Unsupported zone target."
  fromRules .firewalld (Import.shorten 120 s!"firewalld {name}") "New ingress traffic assigned to this zone only. Other zones, policies, routing and state are outside scope. Named services are conditional until their definitions are known." chain family [.ipv4,.ipv6] ["input"] defaultAction entries


/-- ARM properties may be nested or flattened by the Azure CLI. -/
private def properties (j : Json) : Json := (j.field? "properties").getD j
private def textField (j : Json) (key : String) : Option String :=
  match j.field? key with | some (.str s) => some s | _ => none

private def stringEntries (j : Json) (single multiple : String) : Except (Array Issue) (List String) := do
  let one ← match j.field? single with
    | none | some .null => pure []
    | some (.str s) => pure (if s.isEmpty then [] else [s])
    | _ => fail 1 "Expected a string field."
  let many ← match j.field? multiple with
    | none | some .null => pure []
    | some (.arr xs) => xs.toList.mapM fun v => match v with
      | .str s => pure s | _ => fail 1 "Expected a list of strings."
    | _ => fail 1 "Expected a list field."
  if (one ++ many).length > Limits.listEntries then fail 1 "Too many address or port entries."
  else if !one.isEmpty && !many.isEmpty then fail 1 "Conflicting singular and plural rule fields."
  else if (one ++ many).isEmpty then fail 1 "Missing address or port specification."
  else return one ++ many

private def addressFamily (s : String) : Option Family :=
  (Prefix.parse s |>.map (·.family)) <|> (Address.parseRange s |>.map (Address.family ·.1))

private def azureAddresses (family : Family) (items : List String) : Except (Array Issue) (List Json × List String) := do
  let mut addresses := []
  let mut tags := []
  for item in items do
    if item == "*" then addresses := addresses ++ [.str "any"]
    else if let some f := addressFamily item then
      if f == family then addresses := addresses ++ [.str item]
    else if item.toList.head?.any Char.isAlpha && item.all (fun c => c.isAlphanum || c == '.' || c == '-' || c == '_') then
      -- Service tags are not resolved from the network. Overapproximate the matcher and
      -- retain a conditional decision for any packet whose membership is unknown.
      addresses := addresses ++ [.str "any"]
      tags := tags ++ [item]
    else return ← fail 1 "Invalid Azure address or unsupported address reference."
  return (if addresses.contains (.str "any") then ["any"] else addresses, tags)

private def azurePorts (items : List String) : Except (Array Issue) (List Json) :=
  if items.contains "*" then
    if items.length == 1 then pure [] else fail 1 "Wildcard ports cannot be combined with explicit ports."
  else items.mapM fun p => match portValue p with
    | some x => pure x | none => fail 1 "Invalid Azure port or range."

private def hasAsg (j : Json) (key : String) : Bool :=
  match j.field? key with | none | some .null | some (.arr #[]) => false | _ => true

/-- Azure CLI `az network nsg show -o json`; both custom and default rules are required.
Service tags become conditional rules rather than guessed address ranges. -/
def azureNsg : Reader := fun text selection => do
  (Import.checkSize text).mapError (#[·])
  let chain ← select selection "inbound" ["inbound", "outbound"]
  let family := selection.family.getD .ipv4
  let j ← readJson text.toUTF8
  let j := ((located ["name", "priority", "direction"] (stringLines text) j).run 0).1
  let root := properties j
  let some (.arr custom) := root.field? "securityRules" | fail 1 "Missing securityRules in the NSG export."
  let some (.arr defaults) := root.field? "defaultSecurityRules" | fail 1 "Missing defaultSecurityRules in the NSG export."
  if custom.size + defaults.size > Limits.rules then return ← fail 1 "Too many Azure rules."
  for direction in ["inbound", "outbound"] do
    for priority in [65000,65001,65500] do
      unless defaults.any (fun row =>
        let rule := properties row
        (textField rule "direction").any (·.toLower == direction) && rule.field? "priority" == some (.num priority)) do
        throw (#[Import.problem 1 "invalid_rule" "Complete default security rule exports are required."])
  let mut entries : List (Nat × Json) := []
  for row in (custom ++ defaults).toList do
    let rule := properties row
    let n := max 1 (lineOf rule)
    let some direction := textField rule "direction" | fail n "Missing Azure rule direction."
    unless ["inbound","outbound"].contains direction.toLower do throw (#[Import.problem n "invalid_rule" "Unsupported Azure direction."])
    if direction.toLower != chain then continue
    if hasAsg rule "sourceApplicationSecurityGroups" || hasAsg rule "destinationApplicationSecurityGroups" then
      throw (#[Import.problem n "invalid_rule" "Application security group address membership is not available in this export."])
    let some (.num priority) := rule.field? "priority" | fail n "Missing Azure priority."
    if priority < 100 || priority > 65500 then throw (#[Import.problem n "invalid_rule" "Azure priority is out of range."])
    let some access := textField rule "access" | fail n "Missing Azure rule access."
    let some access := if access.toLower == "allow" then some Action.allow else if access.toLower == "deny" then some .deny else none | fail n "Unknown Azure rule access."
    let some protocol := textField rule "protocol" | fail n "Missing Azure rule protocol."
    let protocol ← match protocol.toLower with
      | "*" => pure (Json.str "any")
      | "tcp" => pure (.str "tcp")
      | "udp" => pure (.str "udp")
      | "icmp" => pure (.str (if family == .ipv4 then "icmp" else "icmpv6"))
      | "esp" => pure (.num 50)
      | "ah" => pure (.num 51)
      | _ => fail n "Unsupported Azure protocol."
    let sourceSpecs ← stringEntries rule "sourceAddressPrefix" "sourceAddressPrefixes"
    let destinationSpecs ← stringEntries rule "destinationAddressPrefix" "destinationAddressPrefixes"
    let (source,sourceTags) ← azureAddresses family sourceSpecs
    let (destination,destinationTags) ← azureAddresses family destinationSpecs
    let sp ← azurePorts (← stringEntries rule "sourcePortRange" "sourcePortRanges")
    let dp ← azurePorts (← stringEntries rule "destinationPortRange" "destinationPortRanges")
    if source.isEmpty || destination.isEmpty then continue
    let name := (textField row "name").getD s!"rule-{priority}"
    let mut fields : Array (String × Json) := #[("id",.str s!"azure-{priority}"),("description",.str (Import.describe name [])),("priority",.num priority),
      ("action",.str access.name),("protocol",protocol),("source",oneOrMore source),("destination",oneOrMore destination)]
    if !sp.isEmpty then fields := fields.push ("sourcePorts",oneOrMore sp)
    if !dp.isEmpty then fields := fields.push ("destinationPorts",oneOrMore dp)
    if !sourceTags.isEmpty || !destinationTags.isEmpty then
      fields := fields ++ #[("conditional",.bool true),("condition",.str (Import.shortenCondition s!"Azure unresolved source membership: {String.intercalate "," sourceSpecs}; destination membership: {String.intercalate "," destinationSpecs}"))]
    entries := entries ++ [(n,.obj fields)]
  if entries.isEmpty then throw (#[Import.problem 1 "invalid_rule" "No rules for the selected NSG direction."])
  -- The canonical decoder orders priorities. Sort source-line associations in the same order.
  let ordered := entries.mergeSort fun a b =>
    let priority (j : Json) := match j.field? "priority" with | some (.num p) => p | _ => 0
    priority a.2 ≤ priority b.2
  fromRules .azureNsg (Import.shorten 120 ((textField j "name").getD "Azure network security group"))
    "New connections for one NSG and direction. Service tags are conditional. NIC and subnet composition, routing, state and application security group membership are outside scope."
    chain family [.ipv4,.ipv6] ["inbound","outbound"] .deny ordered

end ConfigGuard.OtherFirewalls
