import ConfigGuard.Analyze
import ConfigGuard.Chain
import ConfigGuard.Decode
import ConfigGuard.Export
import Std.Data.HashMap
import Std.Data.HashSet

/-!
# What the importers have in common

An importer reads the rules of a firewall and turns them into a `Chain`. This module makes a
policy from the chain, with the names, descriptions and queries that readers see.
-/

namespace ConfigGuard.Import

/-- The line of every string in a valid JSON text. -/
def stringLines (text : String) : Array Nat := Id.run do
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

/--
Adds to every object the line of its most telling field, as a field without a name in front of the others.
The state counts the strings so far.
-/
partial def located (anchors : List String) (lines : Array Nat) : Json → StateM Nat Json
  | .str s => do modify (· + 1); return .str s
  | .arr items => return .arr (← items.mapM (located anchors lines))
  | .obj fields => do
    let mut line := lines.getD (← get) 0
    let mut out := #[]
    for (key, value) in fields do
      if anchors.contains key then line := lines.getD (← get) line
      modify (· + 1)
      out := out.push (key, ← located anchors lines value)
    return .obj (#[("", .num line)] ++ out)
  | j => return j

def lineOf (j : Json) : Nat :=
  match j.field? "" with
  | some (.num n) => n.toNat
  | _ => 0

/-- Rules visited while following calls. A chain counts once for every call. -/
def maxVisited : Nat := 4096

/-- Nesting of calls. -/
def maxDepth : Nat := 16

/-- Longest interface name in Linux. -/
def maxInterface : Nat := 15

/-- Why a rule has no counterpart in the policy. -/
inductive Skip
  /-- It only applies to connections that are already open, or to unusual packets. -/
  | state
  /-- It is about another interface. -/
  | interface
  /-- It is about the other address family. -/
  | family
  /-- It counts, logs or marks packets, but does not decide. -/
  | effect
  /-- No packet gets to it, because the rules before it return, or its chain is called for others. -/
  | unreachable
deriving Repr, DecidableEq, Inhabited

def Skip.name : Skip → String
  | state => "state"
  | interface => "interface"
  | family => "family"
  | effect => "effect"
  | unreachable => "unreachable"

/-- How the rules are written. -/
inductive Format
  | iptables
  | nftables
  | securityGroups
  | ufw
  | firewalld
  | azureNsg
deriving Repr, DecidableEq, Inhabited

def Format.name : Format → String
  | iptables => "iptables"
  | nftables => "nftables"
  | securityGroups => "aws-security-groups"
  | ufw => "ufw"
  | firewalld => "firewalld"
  | azureNsg => "azure-nsg"

/-- What to import. Without a value, a likely one is chosen. An empty interface name stands for an
interface that no rule names. -/
structure Selection where
  family : Option Family := none
  chain : Option String := none
  input : Option String := none
  output : Option String := none
  /-- The identifiers of security groups that a resource has. -/
  groups : List String := []
deriving Repr, Inhabited

/-- A security group of the text. -/
structure Group where
  id : String
  name : String
deriving Repr, Inhabited

structure Imported where
  format : Format
  /-- The families that the text can be read as. -/
  families : List Family
  family : Family
  /-- The built-in chains, hooks of nftables, or directions of security groups that can be imported. -/
  chains : List String
  /-- The interfaces that the rules name. -/
  interfaces : List String
  chain : String
  input : String
  output : String
  groups : List String
  availableGroups : List Group
  policy : Policy
  /-- The line of each rule of the policy. -/
  lines : List Nat
  /-- The lines of rules that were left out. -/
  skipped : List (Nat × Skip)
deriving Repr, Inhabited

def problem (line : Nat) (code message : String) : Issue :=
  { kind := .semantic, code, message, line }

/-- Input text shortened for use in a message. -/
def quote (s : String) : String :=
  let short := (s.take 60).toString
  if short.length < s.length then s!"'{short}…'" else s!"'{short}'"

def protocolNumbers : List (String × Nat) := [
  ("tcp", 6), ("udp", 17), ("icmp", 1), ("igmp", 2), ("ipencap", 4), ("ipip", 4), ("ipv6", 41),
  ("gre", 47), ("esp", 50), ("ipv6-crypt", 50), ("ah", 51), ("ipv6-auth", 51), ("ospf", 89),
  ("ospfigp", 89), ("ipv6-icmp", 58), ("icmpv6", 58), ("pim", 103), ("vrrp", 112), ("l2tp", 115),
  ("dccp", 33), ("comp", 108), ("sctp", 132), ("ipv6-mh", 135), ("mobility-header", 135), ("udplite", 136)]

def everyPort : List Interval := [⟨0, maxPort⟩]

/-- Targets that let the packet go on to the next rule. -/
def passingTargets : List String := [
  "LOG", "NFLOG", "ULOG", "AUDIT", "MARK", "CONNMARK", "SECMARK", "CONNSECMARK", "TCPMSS",
  "TCPOPTSTRIP", "TOS", "DSCP", "TTL", "HL", "ECN", "CHECKSUM", "CLASSIFY", "SET", "TRACE", "CT",
  "NOTRACK", "LED", "RATEEST", "TEE", "HMARK", "IDLETIMER"]

/-- Targets that leave the decision to something else, such as a program. -/
def openTargets : List String := ["NFQUEUE", "QUEUE", "SYNPROXY", "TARPIT"]

structure Build where
  /-- Rules visited so far. Also numbers the conditions outside the model. -/
  visited : Nat := 0
  lines : Std.HashMap String Nat := {}
  skipped : Std.HashMap Nat Skip := {}
  /-- Lines with a rule that decides. -/
  deciding : List Nat := []

def shorten (length : Nat) (s : String) : String :=
  if s.length ≤ length then s else (s.take (length - 1)).toString ++ "…"

def printable (s : String) : String :=
  s.map fun c => if c.toNat < 0x20 || c.toNat == 0x7f then ' ' else c

/-- The text of a rule and the calls that lead to it. -/
def describe (text : String) (calls : List String) : String :=
  let via := if calls.isEmpty then "" else s!" (via {", ".intercalate calls.reverse})"
  let room := Limits.descriptionLength - via.length
  shorten Limits.descriptionLength (shorten room (printable text) ++ via)

/-- Shortens the text of a condition. The hash keeps different long texts apart. -/
def shortenCondition (s : String) : String :=
  if s.length ≤ Limits.descriptionLength then s
  else s!"{s.take (Limits.descriptionLength - 24)}… #{s.hash}"

/-- The addresses of the public Internet. Special-purpose networks are left out. -/
def publicAddresses : Family → List Interval
  | .ipv4 =>
    let block (a b c d len : Nat) : Interval :=
      let lo := a * 2 ^ 24 + b * 2 ^ 16 + c * 2 ^ 8 + d
      ⟨lo, lo + 2 ^ (32 - len) - 1⟩
    minusUnion [Family.ipv4.addresses] [block 0 0 0 0 8, block 10 0 0 0 8, block 100 64 0 0 10,
      block 127 0 0 0 8, block 169 254 0 0 16, block 172 16 0 0 12, block 192 168 0 0 16,
      block 224 0 0 0 3]
  -- 2000::/3, the only part that is assigned for it.
  | .ipv6 => [⟨firstIPv6 + 2 ^ 125, firstIPv6 + 2 ^ 126 - 1⟩]

/-- Asks which well-known services the Internet can reach. -/
def serviceQueries (family : Family) : List Query :=
  Analyze.sensitiveServices.map fun (port, service) => {
    id := (service.map fun c => if c == ' ' then '-' else c).toLower
    description := s!"{service} (TCP port {port}) from public addresses"
    matcher := { Matcher.everything family.only with
      protocols := [.single Protocol.tcp], source := publicAddresses family
      destinationPorts := [.single port] } }

/-- Whether an interface probably leads to the outside. -/
def looksExternal (name : String) : Bool :=
  ["eth", "en", "wl", "ww", "ppp", "bond", "venet"].any (name.startsWith ·)

def lineList (lines : List Nat) : String :=
  let shown := ", ".intercalate ((lines.take 3).map toString)
  let more := if lines.length > 3 then s!" and {lines.length - 3} more" else ""
  s!"{if lines.length = 1 then "line" else "lines"} {shown}{more}"

/-- A short text from which identifiers can be made. -/
def label (s : String) : String :=
  (s.take 40).toString.map fun c =>
    if c.isAlphanum || c == '-' || c == '_' || c == '.' then c else '_'

/-- Makes identifiers unique. A rule appears once per call of its chain, or in several parts. -/
def uniqueIds (rules : List Rule) : List Rule := Id.run do
  let mut seen : Std.HashMap String Nat := {}
  let mut out := #[]
  for r in rules do
    let n := seen.getD r.id 0 + 1
    seen := seen.insert r.id n
    out := out.push (if n = 1 then r else { r with id := s!"{r.id}.{n}" })
  return out.toList

def interface (name : String) : Except Issue String :=
  if name.length ≤ maxInterface && name.all fun c => c.toNat > 0x20 && c.toNat != 0x7f then
    return name
  else throw { kind := .schema, code := "invalid_interface"
               message := s!"Interface names have at most {maxInterface} characters." }

/-- An importer. -/
abbrev Reader := String → Selection → Except (Array Issue) Imported

def checkSize (text : String) : Except Issue Unit :=
  if text.utf8ByteSize > Limits.bytes then
    throw { kind := .syntax, code := "document_too_large"
            message := s!"Documents have at most {Limits.bytes} bytes." }
  else return ()

/-- Which packets of the host a chain sees. -/
inductive Direction
  | arriving
  | through
  | leaving
deriving Repr, DecidableEq

/-- What a chain is about, apart from its rules. -/
structure Subject where
  format : Format
  families : List Family
  family : Family
  chains : List String
  chain : String
  direction : Direction
  interfaces : List String := []
  input : String := ""
  output : String := ""
  groups : List String := []
  availableGroups : List Group := []
  /-- Name of the policy. -/
  name : String
  /-- Which connections the policy is about, for the description. -/
  scope : String
  /-- Where the rules are from. -/
  origin : String
  /-- What the text also has, but the policy does not. -/
  ignored : List String := []

/-- The connections that a host sees on the chosen interfaces. -/
def hostScope (family : Family) (direction : Direction) (input output : String) : String :=
  let named (name : String) := if name.isEmpty then "an interface no rule names" else name
  match direction with
  | .arriving => s!"New {family.name} connections to this host that arrive on {named input}."
  | .leaving => s!"New {family.name} connections from this host that leave on {named output}."
  | .through => s!"New {family.name} connections through this host, from {named input} to \
      {named output}."

def Subject.describe (s : Subject) (skipped : List (Nat × Skip)) (conditional : Bool) :
    String :=
  let part (why : Skip) (what : String) : List String :=
    match (skipped.filter (·.2 = why)).map (·.1) with
    | [] => []
    | lines => [s!"{what} ({lineList lines})"]
  let left := part .state "for packets that open no connection" ++
    part .interface "for other interfaces" ++ part .family "for the other address family" ++
    part .effect "without a decision" ++ part .unreachable "that no packet reaches"
  shorten Limits.descriptionLength <| s.scope ++ s!" From {s.origin}." ++
    (if left.isEmpty then "" else s!" Left out: rules {", ".intercalate left}.") ++
    (if conditional then " Conditional rules have conditions that cannot be analyzed." else "") ++
    (if s.ignored.isEmpty then "" else s!" Not read: {", ".intercalate s.ignored}.") ++
    (if s.direction = .leaving then "" else " Queries: what public addresses can reach.")

/--
Makes a policy from a chain. The result always decodes: `Decode` has the last word on size. `reached`
has lines that packets get to although the policy has no rule for them. `clean` may drop rules that
make no difference.
-/
def assemble (s : Subject) (tree : Chain) (defaultAction : Action) (state : Build)
    (reached : List Nat := []) (clean : List Rule → List Rule := id) : Except Issue Imported := do
  let rules := (clean (tree.toRules s.family.only)).map fun r =>
    { r with condition := shortenCondition r.condition
             description := shorten Limits.descriptionLength r.description }
  if rules.length > Limits.rules then
    throw { kind := .semantic, code := "too_complex"
            message := s!"The chain expands to {rules.length} rules; at most {Limits.rules} are \
              allowed." }
  let lines := rules.map fun r => state.lines.getD r.id 0
  let present : Std.HashSet Nat := .ofList (lines ++ reached)
  let lost := (state.deciding.filter (!present.contains ·)).map (·, Skip.unreachable)
  let skipped := (state.skipped.insertMany lost).toList.mergeSort (·.1 ≤ ·.1)
  let asks := s.direction != .leaving
  let policy : Policy := {
    name := s.name, families := s.family.only
    description := s.describe skipped (rules.any (·.conditional))
    defaultAction, rules := uniqueIds rules, invariants := [], isPartial := true
    zones := if asks then
      [{ name := "public", trust := .untrusted, addresses := publicAddresses s.family }] else []
    queries := if asks then serviceQueries s.family else [] }
  if let .error issues := decodePolicy (Export.policy policy) then
    throw { kind := .semantic, code := "too_complex"
            message := (issues[0]?.map (·.message)).getD "The chain is too complex." }
  return { s with policy, lines, skipped }

end ConfigGuard.Import
