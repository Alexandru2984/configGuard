import ConfigGuard.Address
import ConfigGuard.Json
import ConfigGuard.Policy
import Std.Data.HashSet

/-!
# From JSON to policies

Decoding rejects anything it does not fully understand: unknown fields, ambiguous addresses,
references to undefined zones and combinations without a defined meaning. All problems are
collected, each with a JSON Pointer to its location.

This step is trusted: the theorems are about the decoded `Policy`, not about the JSON text.
-/

namespace ConfigGuard

namespace Limits
/-- Largest accepted document in bytes. -/
def bytes : Nat := 262144
/-- Largest accepted request with two versions of a policy. -/
def comparisonBytes : Nat := 2 * bytes
def rules : Nat := 1000
def zones : Nat := 64
def invariants : Nat := 64
def queries : Nat := 32
/-- Entries of one address or port list. -/
def listEntries : Nat := 64
/-- Boxes of one rule, invariant or query. -/
def boxesPerMatcher : Nat := 1024
/-- Boxes of all rules together. -/
def boxesPerPolicy : Nat := 4096
def idLength : Nat := 64
def nameLength : Nat := 120
def descriptionLength : Nat := 500
/-- Longest address, range or reference to a zone. -/
def addressLength : Nat := 100
/-- Problems reported for one document. -/
def issues : Nat := 50
end Limits

/-- The document format accepted by this version. -/
def schemaVersion : Nat := 1

/-- The stage that rejected a document. -/
inductive IssueKind
  /-- Not JSON. -/
  | syntax
  /-- JSON of the wrong shape. -/
  | schema
  /-- The right shape, but without a consistent meaning. -/
  | semantic
deriving Repr, DecidableEq, Inhabited

structure Issue where
  kind : IssueKind
  code : String
  message : String
  /-- JSON Pointer (RFC 6901). -/
  path : String := ""
  line : Option Nat := none
  column : Option Nat := none
deriving Repr, Inhabited

namespace Decode

private abbrev Decoder := StateM (Array Issue)

private def report (kind : IssueKind) (path code message : String) : Decoder Unit :=
  modify fun issues =>
    if issues.size < Limits.issues then issues.push { kind, code, message, path } else issues

private def schema {α : Type} (path code message : String) : Decoder (Option α) := do
  report .schema path code message
  return none

private def semantic {α : Type} (path code message : String) : Decoder (Option α) := do
  report .semantic path code message
  return none

/-- Input text shortened for use in a message. -/
private def quote (s : String) : String :=
  let short := s.take 60 |>.toString
  if short.length < s.length then s!"'{short}…'" else s!"'{short}'"

private def object (path : String) (allowed required : List String) (j : Json) :
    Decoder (Option Json) := do
  let .obj fields := j | schema path "wrong_type" "Expected an object."
  let mut ok := true
  for (key, _) in fields do
    unless allowed.contains key do
      report .schema path "unknown_field"
        s!"Unknown field {quote key}. Known fields: {", ".intercalate allowed}."
      ok := false
  for key in required do
    if (j.field? key).isNone then
      report .schema path "missing_field" s!"The field '{key}' is required."
      ok := false
  return if ok then some j else none

private def text (path : String) (maxLength : Nat) (j : Json) : Decoder (Option String) := do
  let .str s := j | schema path "wrong_type" "Expected a string."
  if s.length > maxLength then
    schema path "too_long" s!"At most {maxLength} characters are allowed."
  else if s.any fun c => (c.toNat < 0x20 && c != '\n' && c != '\t') || c.toNat == 0x7f then
    schema path "control_character" "Control characters are not allowed."
  else return some s

private def optionalText (path key : String) (maxLength : Nat) (j : Json) :
    Decoder (Option String) :=
  match j.field? key with
  | none => return some ""
  | some v => text s!"{path}/{key}" maxLength v

/-- True or false. Without a value, false. -/
private def optionalFlag (path key : String) (j : Json) : Decoder (Option Bool) :=
  match j.field? key with
  | none => return some false
  | some (.bool b) => return some b
  | some _ => schema s!"{path}/{key}" "wrong_type" "Expected true or false."

private def identifier (path : String) (j : Json) : Decoder (Option String) := do
  let some s ← text path Limits.idLength j | return none
  let valid (c : Char) := c.isAlphanum || c == '-' || c == '_' || c == '.'
  if s.isEmpty || !s.all valid then
    schema path "invalid_identifier" "Use letters, digits, '-', '_' and '.' only."
  else return some s

private def choice {α : Type} (path : String) (options : List (String × α)) (j : Json) :
    Decoder (Option α) := do
  if let .str s := j then
    if let some (_, a) := options.find? (·.1 == s) then return some a
  schema path "invalid_value" s!"Expected one of: {", ".intercalate (options.map (·.1))}."

private def action (path : String) : Json → Decoder (Option Action) :=
  choice path [("allow", .allow), ("deny", .deny)]

/-- Decodes every item, so that all problems are reported, and fails if one of them failed. -/
private def each {α : Type} (path : String) (f : String → Json → Decoder (Option α))
    (items : Array Json) : Decoder (Option (List α)) := do
  let mut out := #[]
  let mut ok := true
  for h : i in [0:items.size] do
    match ← f s!"{path}/{i}" items[i] with
    | some a => out := out.push a
    | none => ok := false
  return if ok then some out.toList else none

private def list {α : Type} (path : String) (maxItems : Nat)
    (f : String → Json → Decoder (Option α)) (j : Json) : Decoder (Option (List α)) := do
  let .arr items := j | schema path "wrong_type" "Expected an array."
  if items.size > maxItems then
    schema path "too_many_items" s!"At most {maxItems} items are allowed."
  else each path f items

private def optionalList {α : Type} (path key : String) (maxItems : Nat)
    (f : String → Json → Decoder (Option α)) (j : Json) : Decoder (Option (List α)) :=
  match j.field? key with
  | none => return some []
  | some v => list s!"{path}/{key}" maxItems f v

/-- One value or a non-empty array of values. -/
private def oneOrMore {α : Type} (path : String) (f : String → Json → Decoder (Option α))
    (j : Json) : Decoder (Option (List α)) := do
  match j with
  | .arr #[] => schema path "empty_list" "The list must have at least one entry."
  | .arr _ => list path Limits.listEntries f j
  | _ => return (← f path j).map ([·])

private def everyPort : Interval := ⟨0, maxPort⟩

private def splitPair (separator s : String) : Option (String × String) :=
  match s.splitOn separator with
  | [a, b] => some (a, b)
  | _ => none

/-- An address, a prefix or a range. -/
private def addressLiteral (fs : Families) (path s : String) : Decoder (Option Interval) := do
  if let some c := Prefix.parse s then
    unless fs.list.contains c.family do return ← undeclared c.family
    if c.network ≠ c.addr then
      return ← semantic path "cidr_host_bits_set" s!"{quote s} has host bits set. Did you mean \
        '{Address.render (c.family.first + c.network)}/{c.len}'?"
    return some c.toInterval
  if let some (lo, hi) := Address.parseRange s then
    unless fs.list.contains (Address.family lo) do return ← undeclared (Address.family lo)
    if hi < lo then
      return ← semantic path "inverted_range" s!"The range {quote s} ends before it starts."
    return some ⟨lo, hi⟩
  semantic path "invalid_address" s!"{quote s} is not an address, a prefix such as 10.0.0.0/8 or \
    a range such as 10.0.0.1-10.0.0.9."
where
  undeclared (f : Family) : Decoder (Option Interval) :=
    semantic path "undeclared_family" s!"{quote s} is an {f.name} address, but the policy is not \
      about {f.name}. The field 'families' of the policy says what it is about."

private def address (fs : Families) (zones : List Zone) (path : String) (j : Json) :
    Decoder (Option (List Interval)) := do
  let some s ← text path Limits.addressLength j | return none
  if s == "any" then return some [fs.addresses]
  if let some name := s.dropPrefix? "zone:" then
    let name := name.toString
    match zones.find? (·.name == name) with
    | some z => return some z.addresses
    | none => semantic path "unknown_zone" s!"The zone {quote name} is not defined."
  else return (← addressLiteral fs path s).map ([·])

private def addresses (fs : Families) (zones : List Zone) (path : String) (j : Json) :
    Decoder (Option (List Interval)) :=
  return (← oneOrMore path (address fs zones) j).map List.flatten

private def port (path : String) (j : Json) : Decoder (Option Interval) := do
  match j with
  | .num n =>
    if 0 ≤ n && n ≤ maxPort then return some (.single n.toNat) else invalid
  | .str s =>
    if s == "any" then return some everyPort
    let some (a, b) := splitPair "-" s | invalid
    let some lo := parseDecimal 5 a | invalid
    let some hi := parseDecimal 5 b | invalid
    if hi > maxPort then return ← invalid
    if hi < lo then
      return ← semantic path "inverted_range" s!"The range {quote s} ends before it starts."
    return some ⟨lo, hi⟩
  | _ => invalid
where
  invalid {α : Type} : Decoder (Option α) :=
    semantic path "invalid_port"
      s!"Expected a port from 0 to {maxPort}, a range such as \"8000-8010\" or \"any\"."

private def ports (path key : String) (j : Json) : Decoder (Option (List Interval)) :=
  match j.field? key with
  | none => return some [everyPort]
  | some v => oneOrMore s!"{path}/{key}" port v

private def protocol (path : String) (j : Json) : Decoder (Option Interval) := do
  match j with
  | .num n =>
    if 0 ≤ n && n ≤ maxProtocol then return some (.single n.toNat)
  | .str "any" => return some ⟨0, maxProtocol⟩
  | .str "tcp" => return some (.single Protocol.tcp)
  | .str "udp" => return some (.single Protocol.udp)
  | .str "icmp" => return some (.single Protocol.icmp)
  | .str "icmpv6" => return some (.single Protocol.icmpv6)
  | .str s =>
    if let some (a, b) := splitPair "-" s then
      if let (some lo, some hi) := (parseDecimal 3 a, parseDecimal 3 b) then
        if lo ≤ hi && hi ≤ maxProtocol then return some ⟨lo, hi⟩
  | _ => pure ()
  schema path "invalid_value" s!"Expected any, tcp, udp, icmp, icmpv6, a protocol number \
    from 0 to {maxProtocol} or a range such as \"18-255\"."

private def matcherFields : List String :=
  ["protocol", "source", "destination", "sourcePorts", "destinationPorts"]

private def matcher (fs : Families) (zones : List Zone) (path : String) (j : Json) :
    Decoder (Option Matcher) := do
  let some protocolField := j.field? "protocol" | return none
  let some sourceField := j.field? "source" | return none
  let some destinationField := j.field? "destination" | return none
  let protocols? ← oneOrMore s!"{path}/protocol" protocol protocolField
  let source? ← addresses fs zones s!"{path}/source" sourceField
  let destination? ← addresses fs zones s!"{path}/destination" destinationField
  let sourcePorts? ← ports path "sourcePorts" j
  let destinationPorts? ← ports path "destinationPorts" j
  let some protocols := protocols? | return none
  let hasPorts := (j.field? "sourcePorts").isSome || (j.field? "destinationPorts").isSome
  if hasPorts && !protocols.all fun p =>
      p == .single Protocol.tcp || p == .single Protocol.udp then
    return ← semantic path "ports_without_tcp_or_udp"
      "Ports can only be used when every listed protocol is \"tcp\" or \"udp\"."
  let some source := source? | return none
  let some destination := destination? | return none
  -- Otherwise an invariant about it would hold for no good reason.
  unless fs.list.any fun f => f.addresses.meets source && f.addresses.meets destination do
    return ← semantic path "family_mismatch" "The source and the destination have no address \
      family in common, so no packet matches."
  let some sourcePorts := sourcePorts? | return none
  let some destinationPorts := destinationPorts? | return none
  let m : Matcher := { protocols, source, destination, sourcePorts, destinationPorts }
  if m.boxCount > Limits.boxesPerMatcher then
    semantic path "too_complex"
      s!"The combinations of protocols, addresses and ports exceed {Limits.boxesPerMatcher}."
  else return some m

private def zone (fs : Families) (path : String) (j : Json) : Decoder (Option Zone) := do
  let some j ← object path ["name", "trust", "addresses"] ["name", "trust", "addresses"] j
    | return none
  let name? ← identifier s!"{path}/name" (j.field? "name" |>.getD .null)
  let trust? ← choice s!"{path}/trust"
    [("untrusted", Trust.untrusted), ("restricted", .restricted), ("trusted", .trusted)]
    (j.field? "trust" |>.getD .null)
  let addresses? ← addresses fs [] s!"{path}/addresses" (j.field? "addresses" |>.getD .null)
  let some name := name? | return none
  let some trust := trust? | return none
  let some addresses := addresses? | return none
  return some { name, trust, addresses }

private def priority (path : String) (j : Json) : Decoder (Option (Option Nat)) :=
  match j.field? "priority" with
  | none => return some none
  | some (.num n) =>
    if 0 ≤ n && n ≤ 1000000 then return some (some n.toNat)
    else schema s!"{path}/priority" "invalid_value" "Expected an integer from 0 to 1000000."
  | some _ => schema s!"{path}/priority" "wrong_type" "Expected an integer."

private def rule (fs : Families) (zones : List Zone) (path : String) (j : Json) :
    Decoder (Option (Option Nat × Rule)) := do
  let some j ← object path (["id", "description", "priority", "action", "conditional",
      "condition"] ++ matcherFields)
    ["id", "action", "protocol", "source", "destination"] j | return none
  let id? ← identifier s!"{path}/id" (j.field? "id" |>.getD .null)
  let description? ← optionalText path "description" Limits.descriptionLength j
  let priority? ← priority path j
  let action? ← action s!"{path}/action" (j.field? "action" |>.getD .null)
  let conditional? ← optionalFlag path "conditional" j
  let condition? ← optionalText path "condition" Limits.descriptionLength j
  let matcher? ← matcher fs zones path j
  let some id := id? | return none
  let some description := description? | return none
  let some priority := priority? | return none
  let some action := action? | return none
  let some conditional := conditional? | return none
  let some condition := condition? | return none
  let some matcher := matcher? | return none
  if !conditional && !condition.isEmpty then
    return ← semantic s!"{path}/condition" "condition_without_conditional"
      "Only a rule with \"conditional\": true can have a condition."
  return some (priority, { id, description, action, matcher, conditional, condition })

private def severity (path : String) : Json → Decoder (Option Severity) :=
  choice path ([Severity.low, .medium, .high, .critical].map fun s => (s.name, s))

private def invariant (fs : Families) (zones : List Zone) (path : String) (j : Json) :
    Decoder (Option Invariant) := do
  let some j ← object path (["id", "description", "expect", "severity"] ++ matcherFields)
    ["id", "expect", "protocol", "source", "destination"] j | return none
  let id? ← identifier s!"{path}/id" (j.field? "id" |>.getD .null)
  let description? ← optionalText path "description" Limits.descriptionLength j
  let expect? ← action s!"{path}/expect" (j.field? "expect" |>.getD .null)
  let severity? ← match j.field? "severity" with
    | none => pure (some Severity.high)
    | some v => severity s!"{path}/severity" v
  let matcher? ← matcher fs zones path j
  let some id := id? | return none
  let some description := description? | return none
  let some expect := expect? | return none
  let some severity := severity? | return none
  let some matcher := matcher? | return none
  return some { id, description, matcher, expect, severity }

private def query (fs : Families) (zones : List Zone) (path : String) (j : Json) : Decoder (Option Query) := do
  let some j ← object path (["id", "description"] ++ matcherFields)
    ["id", "protocol", "source", "destination"] j | return none
  let id? ← identifier s!"{path}/id" (j.field? "id" |>.getD .null)
  let description? ← optionalText path "description" Limits.descriptionLength j
  let matcher? ← matcher fs zones path j
  let some id := id? | return none
  let some description := description? | return none
  let some matcher := matcher? | return none
  return some { id, description, matcher }

/-- Reports every value that repeats an earlier one. -/
private def unique (path field code : String) (values : List String) : Decoder Unit := do
  let mut seen : Std.HashSet String := {}
  for (value, i) in values.zipIdx do
    if seen.contains value then
      report .semantic s!"{path}/{i}/{field}" code s!"{quote value} is already used."
    seen := seen.insert value

/-- Rules in evaluation order. Priorities must be given to all rules or to none. -/
private def order (rules : List (Option Nat × Rule)) : Decoder (List Rule) := do
  let prioritized := rules.filterMap fun (p, r) => p.map (·, r)
  if prioritized.isEmpty then return rules.map (·.2)
  if prioritized.length ≠ rules.length then
    for ((p, _), i) in rules.zipIdx do
      if p.isNone then
        report .semantic s!"/rules/{i}" "missing_priority"
          "Either every rule has a priority or none has."
    return []
  unique "/rules" "priority" "duplicate_priority" (prioritized.map fun (p, _) => toString p)
  return (orderByPriority prioritized).map (·.2)

/-- What the policy is about: IPv4, unless it says something else. -/
private def families (j : Json) : Decoder (Option Families) := do
  let some value := j.field? "families" | return some .ipv4
  let options := [Family.ipv4, .ipv6].map fun f => (f.key, f)
  let some fs ← oneOrMore "/families" (choice · options) value | return none
  match fs with
  | [.ipv4] => return some .ipv4
  | [.ipv6] => return some .ipv6
  | [.ipv4, .ipv6] | [.ipv6, .ipv4] => return some .both
  | _ => semantic "/families" "duplicate_family" "Every family can only be listed once."

private def policy (j : Json) : Decoder (Option Policy) := do
  let some version := j.field? "schemaVersion"
    | schema "" "missing_field" "The field 'schemaVersion' is required."
  unless version == .num schemaVersion do
    return ← schema "/schemaVersion" "unsupported_schema_version"
      s!"This version supports schemaVersion {schemaVersion}."
  let some j ← object "" ["schemaVersion", "name", "description", "families", "defaultAction",
      "partial", "zones", "rules", "invariants", "queries"] ["name", "defaultAction", "rules"] j | return none
  let name? ← text "/name" Limits.nameLength (j.field? "name" |>.getD .null)
  let description? ← optionalText "" "description" Limits.descriptionLength j
  let partial? ← optionalFlag "" "partial" j
  let default? ← action "/defaultAction" (j.field? "defaultAction" |>.getD .null)
  -- Without these, everything that depends on them would be reported, which hides the real problem.
  let some fs ← families j | return none
  let some zones ← optionalList "" "zones" Limits.zones (zone fs) j | return none
  unique "/zones" "name" "duplicate_name" (zones.map (·.name))
  let rules? ← list "/rules" Limits.rules (rule fs zones) (j.field? "rules" |>.getD .null)
  let invariants? ← optionalList "" "invariants" Limits.invariants (invariant fs zones) j
  let queries? ← optionalList "" "queries" Limits.queries (query fs zones) j
  let some rules := rules? | return none
  unique "/rules" "id" "duplicate_id" (rules.map (·.2.id))
  let ordered ← order rules
  let boxes := ordered.foldl (fun n r => n + r.matcher.boxCount) 0
  if boxes > Limits.boxesPerPolicy then
    report .semantic "/rules" "too_complex"
      s!"The rules expand to {boxes} combinations; at most {Limits.boxesPerPolicy} are allowed."
  let some invariants := invariants? | return none
  unique "/invariants" "id" "duplicate_id" (invariants.map (·.id))
  let some queries := queries? | return none
  unique "/queries" "id" "duplicate_id" (queries.map (·.id))
  let some name := name? | return none
  let some description := description? | return none
  let some isPartial := partial? | return none
  let some defaultAction := default? | return none
  return some {
    name, description, families := fs, defaultAction, zones, rules := ordered, invariants, queries
    isPartial }

end Decode

/-- Why two policies cannot be compared, if they cannot. -/
def incomparable (before after : Policy) : Option Issue :=
  if before.families = after.families then none
  else some { kind := .semantic, code := "different_families", path := "/after/families"
              message := "Both versions must be about the same address families." }

namespace Decode

/-- An object with two versions of a policy. -/
private def versions (j : Json) : Decoder (Option (Policy × Policy)) := do
  let fields := ["before", "after"]
  let some j ← object "" fields fields j | return none
  let read (key : String) : Decoder (Option Policy) := do
    let (p?, issues) := (policy ((j.field? key).getD .null)).run #[]
    for i in issues do report i.kind s!"/{key}{i.path}" i.code i.message
    return p?
  let before? ← read "before"
  let after? ← read "after"
  let some before := before? | return none
  let some after := after? | return none
  if let some i := incomparable before after then report i.kind i.path i.code i.message
  return some (before, after)

/-- An object in which every value is a string or, for the fields in `lists`, an array of strings. -/
private def strings (allowed required lists : List String) (j : Json) :
    Decoder (Option (List (String × List String))) := do
  let some (.obj fields) ← object "" allowed required j | return none
  let mut out := #[]
  for (key, value) in fields do
    let isList := lists.contains key
    let texts? := match value with
      | .str s => if isList then none else some [s]
      | .arr items => if isList then items.toList.mapM fun
          | .str s => some s
          | _ => none
        else none
      | _ => none
    if let some texts := texts? then out := out.push (key, texts)
    else report .schema s!"/{key}" "wrong_type" s!"Expected {if isList then "a list of strings" else "a string"}."
  return some out.toList

end Decode

private def decoded {α : Type} (d : Decode.Decoder (Option α)) : Except (Array Issue) α :=
  match d.run #[] with
  | (some a, #[]) => .ok a
  | (_, issues) => .error issues

/-- Decodes a parsed document, or explains why it has no meaning as a policy. -/
def decodePolicy (j : Json) : Except (Array Issue) Policy := decoded (Decode.policy j)

/-- Reads JSON text. -/
def readJson (input : ByteArray) (limit : Nat := Limits.bytes) :
    Except (Array Issue) Json :=
  if input.size > limit then
    .error #[{ kind := .syntax, code := "document_too_large",
               message := s!"Documents have at most {limit} bytes." }]
  else
    match Json.parse input with
    | .error e =>
      let (line, column) := Json.position input e.offset
      .error #[{ kind := .syntax, code := e.code, message := e.message, line, column }]
    | .ok j => .ok j

/-- Reads a policy document. -/
def readPolicy (input : ByteArray) : Except (Array Issue) Policy :=
  readJson input >>= decodePolicy

/-- Reads an object with the policies `before` and `after`. -/
def readVersions (input : ByteArray) : Except (Array Issue) (Policy × Policy) := do
  decoded (Decode.versions (← readJson input Limits.comparisonBytes))

/-- Reads an object of strings, and of lists of strings, with the given fields. -/
def readStrings (allowed required lists : List String) (input : ByteArray) :
    Except (Array Issue) (List (String × List String)) := do
  decoded (Decode.strings allowed required lists (← readJson input))

end ConfigGuard
