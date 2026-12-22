import ConfigGuard.Analyze
import ConfigGuard.Chain
import ConfigGuard.Decode
import ConfigGuard.Export
import Std.Data.HashMap
import Std.Data.HashSet

/-!
# Import of iptables rules

Reads the output of `iptables-save` or `iptables -S`, or of `ip6tables`, and turns one built-in chain
of the filter table into a policy. `docs/iptables.md` documents the mapping.

The policy is about the first packet of new connections, on given interfaces. Conditions about
connection state and interfaces have a fixed answer there. All other conditions that a `Matcher`
cannot express make a rule conditional. The resulting `Chain` is flattened by `Chain.toRules`, which
is proved correct; reading the text and choosing the answers is ordinary code covered by tests.
-/

namespace ConfigGuard.Iptables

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
  /-- It counts, logs or marks packets, but does not decide. -/
  | effect
  /-- No packet gets to it, because the rules before it return, or its chain is called for others. -/
  | unreachable
deriving Repr, DecidableEq, Inhabited

def Skip.name : Skip → String
  | state => "state"
  | interface => "interface"
  | effect => "effect"
  | unreachable => "unreachable"

/-- What to import. Without a value, a likely one is chosen. An empty interface name stands for an
interface that no rule names. -/
structure Selection where
  family : Option Family := none
  chain : Option String := none
  input : Option String := none
  output : Option String := none
deriving Repr, Inhabited

structure Imported where
  /-- The families that the text can be read as. -/
  families : List Family
  family : Family
  /-- The built-in chains that can be imported. -/
  chains : List String
  /-- The interfaces that the rules name. -/
  interfaces : List String
  chain : String
  input : String
  output : String
  policy : Policy
  /-- The line of each rule of the policy. -/
  lines : List Nat
  /-- The lines of rules that were left out. -/
  skipped : List (Nat × Skip)
deriving Repr, Inhabited

private def problem (line : Nat) (code message : String) : Issue :=
  { kind := .semantic, code, message, line }

/-- Input text shortened for use in a message. -/
private def quote (s : String) : String :=
  let short := (s.take 60).toString
  if short.length < s.length then s!"'{short}…'" else s!"'{short}'"

/-! ## Lines -/

/-- Splits a line at spaces. Text in double quotes is one word and may contain escapes. -/
def words (line : String) : Option (List String) := Id.run do
  let mut out := #[]
  let mut word : Option String := none
  let mut quoted := false
  let mut escaped := false
  for c in line.toList do
    if escaped then
      word := some (word.getD "" |>.push c)
      escaped := false
    else if quoted then
      if c == '\\' then escaped := true
      else if c == '"' then quoted := false
      else word := some (word.getD "" |>.push c)
    else if c == '"' then
      quoted := true
      word := some (word.getD "")
    else if c == ' ' || c == '\t' then
      if let some w := word then out := out.push w
      word := none
    else word := some (word.getD "" |>.push c)
  if quoted then return none
  if let some w := word then out := out.push w
  return some out.toList

private structure Line where
  number : Nat
  /-- The rule without the chain it belongs to, as written. -/
  text : String
  words : List String
deriving Inhabited

private structure Ruleset where
  /-- Built-in chains with their default action. -/
  builtin : List (String × Action) := []
  chains : Std.HashMap String (Array Line) := {}
  /-- Other tables that contain rules. -/
  ignored : List String := []

private def builtinChains : List String := ["INPUT", "FORWARD", "OUTPUT"]
private def otherTables : List String := ["nat", "mangle", "raw", "security"]

/-- Removes the counters that `iptables-save -c` puts before a rule. -/
private def withoutCounters (s : String) : String :=
  if s.startsWith "[" then ((s.dropWhile (· != ' ')).trimAscii).toString else s

private def declare (n : Nat) (rs : Ruleset) (name policy : String) : Except Issue Ruleset := do
  if rs.chains.contains name then
    throw (problem n "duplicate_chain" s!"The chain {quote name} is declared twice.")
  let rs := { rs with chains := rs.chains.insert name #[] }
  if builtinChains.contains name then
    match policy with
    | "ACCEPT" => return { rs with builtin := rs.builtin ++ [(name, .allow)] }
    | "DROP" => return { rs with builtin := rs.builtin ++ [(name, .deny)] }
    | _ => throw (problem n "invalid_policy" s!"The policy of {name} must be ACCEPT or DROP.")
  else return rs

/--
What an option and its value tell about the family of a rule. `-p icmp` tells nothing, since
`ip6tables` accepts it too.
-/
private def familySign (option value : String) : Option Family :=
  match option, value with
  | "-s", _ | "-d", _ => (Prefix.parse value).map (·.family)
  | "-p", "ipv6-icmp" | "-p", "icmpv6" => some .ipv6
  | "--reject-with", _ =>
    if value.startsWith "icmp6-" then some .ipv6
    else if value.startsWith "icmp-" then some .ipv4 else none
  | _, _ => none

/--
The parts of a text that contains the output of several commands, each with the family it is about.
The first line says so in the output of `iptables-save`; otherwise the rules may tell.
-/
private def parts (lines : List String) : List (List String × Option Family) :=
  let starts (line : String) : Bool := line.startsWith "# Generated by "
  let family (part : List String) : Option Family :=
    let header := part.headD ""
    if header.startsWith "# Generated by ip6tables-save" then some .ipv6
    else if header.startsWith "# Generated by iptables-save" then some .ipv4
    else part.findSome? fun line =>
      let ws := (words line).getD []
      (ws.zip (ws.drop 1)).findSome? fun (option, value) => familySign option value
  let split := lines.foldr (init := [[]]) fun line out =>
    match out with
    | part :: rest => if starts line then [] :: (line :: part) :: rest else (line :: part) :: rest
    | [] => [[line]]
  split.map fun part => (part, family part)

/-- The lines about a family. Others are left empty, so that every line keeps its number. -/
private def linesOf (family : Family) (parts : List (List String × Option Family)) : List String :=
  parts.flatMap fun (part, f?) => if f?.all (· = family) then part else part.map fun _ => ""

private def readLines (lines : List String) : Except Issue Ruleset := do
  let mut rs : Ruleset := {}
  let mut table := "filter"
  let mut filters := 0
  let mut n := 0
  for raw in lines do
    n := n + 1
    let line := withoutCounters raw.trimAscii.toString
    if line.isEmpty || line.startsWith "#" || line == "COMMIT" then continue
    if line.startsWith "*" then
      table := (line.drop 1).toString
      if table == "filter" then
        filters := filters + 1
        if filters > 1 then
          throw (problem n "duplicate_table" "The filter table appears twice. Import one at a time.")
      else unless otherTables.contains table do
        throw (problem n "unknown_table" s!"Unknown table {quote table}.")
      continue
    let some ws := words line
      | throw (problem n "unterminated_string" "A quoted text does not end on this line.")
    if table != "filter" then
      if ws.head? == some "-A" && !rs.ignored.contains table then
        rs := { rs with ignored := rs.ignored ++ [table] }
      continue
    match ws with
    | "-P" :: name :: policy :: _ => rs ← declare n rs name policy
    | ["-N", name] => rs ← declare n rs name "-"
    | "-A" :: name :: rest =>
      let some lines := rs.chains[name]?
        | throw (problem n "unknown_chain" s!"The chain {quote name} is not declared.")
      -- The words of the command and the chain are separated from the rule by single spaces.
      let text := ((line.drop 2).trimAsciiStart.dropWhile (· != ' ')).trimAscii.toString
      rs := { rs with chains := rs.chains.insert name (lines.push { number := n, text, words := rest }) }
    | first :: policy :: _ =>
      if first.startsWith ":" then rs ← declare n rs (first.drop 1).toString policy
      else throw (unknown n)
    | _ => throw (unknown n)
  if rs.builtin.isEmpty then
    throw { kind := .semantic, code := "no_filter_table"
            message := "The text has no filter table with an INPUT, FORWARD or OUTPUT chain." }
  return rs
where
  unknown (n : Nat) : Issue :=
    problem n "unknown_line" "This line is not part of iptables-save or 'iptables -S' output."

/-! ## Rules -/

/-- Options with a meaning here, with the number of values each one takes. -/
private inductive Opt
  | source | destination | protocol | input | output
  | sourcePort | destinationPort | sourcePorts | destinationPorts | sourceRange | destinationRange
  | state | flags | syn | fragment | icmpType | icmpv6Type | comment | module | jump | goto | counters
deriving DecidableEq

private def Opt.ofWord : String → Option (Opt × Nat)
  | "-s" | "--source" | "--src" => some (.source, 1)
  | "-d" | "--destination" | "--dst" => some (.destination, 1)
  | "-p" | "--protocol" => some (.protocol, 1)
  | "-i" | "--in-interface" => some (.input, 1)
  | "-o" | "--out-interface" => some (.output, 1)
  | "--sport" | "--source-port" => some (.sourcePort, 1)
  | "--dport" | "--destination-port" => some (.destinationPort, 1)
  | "--sports" | "--source-ports" => some (.sourcePorts, 1)
  | "--dports" | "--destination-ports" => some (.destinationPorts, 1)
  | "--src-range" => some (.sourceRange, 1)
  | "--dst-range" => some (.destinationRange, 1)
  | "--state" | "--ctstate" => some (.state, 1)
  | "--tcp-flags" => some (.flags, 2)
  | "--syn" => some (.syn, 0)
  | "-f" | "--fragment" => some (.fragment, 0)
  | "--icmp-type" => some (.icmpType, 1)
  | "--icmpv6-type" => some (.icmpv6Type, 1)
  | "--comment" => some (.comment, 1)
  | "-m" | "--match" => some (.module, 1)
  | "-j" | "--jump" => some (.jump, 1)
  | "-g" | "--goto" => some (.goto, 1)
  | "-c" | "--set-counters" => some (.counters, 2)
  | _ => none

/-- Match extensions whose options are all in `Opt.ofWord` or make a rule conditional. -/
private def knownModules : List String :=
  ["tcp", "udp", "icmp", "icmp6", "state", "conntrack", "comment", "multiport", "iprange"]

private def protocolNumbers : List (String × Nat) := [
  ("tcp", 6), ("udp", 17), ("icmp", 1), ("igmp", 2), ("ipencap", 4), ("ipip", 4), ("ipv6", 41),
  ("gre", 47), ("esp", 50), ("ipv6-crypt", 50), ("ah", 51), ("ipv6-auth", 51), ("ospf", 89),
  ("ospfigp", 89), ("ipv6-icmp", 58), ("icmpv6", 58), ("pim", 103), ("vrrp", 112), ("l2tp", 115),
  ("sctp", 132), ("ipv6-mh", 135), ("mobility-header", 135), ("udplite", 136)]

/-- A rule while it is read. -/
private structure Draft where
  family : Family
  matcher : Matcher := .everything family.only
  /-- The conditions outside the model, as written. -/
  unknown : List String := []
  /-- Set when a condition is false for new connections on the chosen interfaces. -/
  never : Option Skip := none
  target : Option (String × Bool) := none

private def everyPort : List Interval := [⟨0, maxPort⟩]

private def address (family : Family) (s : String) : Except String Interval :=
  match (Prefix.parse s).filter (·.family = family) with
  | some c => return c.toInterval
  | none => throw s!"{quote s} is not an {family.name} address or prefix."

private def addressRange (family : Family) (s : String) : Except String Interval := do
  if let some (lo, hi) := Address.parseRange s then
    if lo ≤ hi && Address.family lo = family then return ⟨lo, hi⟩
  throw s!"{quote s} is not a range of {family.name} addresses."

/-- A port or a range `a:b`, in which either end may be left out. -/
private def portRange (s : String) : Except String Interval := do
  let port (default : Nat) (s : String) : Option Nat :=
    if s.isEmpty then some default else (parseDecimal 5 s).filter (· ≤ maxPort)
  match s.splitOn ":" with
  | [a] => if let some n := port (maxPort + 1) a then if n ≤ maxPort then return .single n
  | [a, b] =>
    if let (some lo, some hi) := (port 0 a, port maxPort b) then if lo ≤ hi then return ⟨lo, hi⟩
  | _ => pure ()
  throw s!"{quote s} is not a port or a range of ports."

/-- A list as `multiport` accepts it, without overlaps. -/
private def portList (s : String) : Except String (List Interval) := do
  let items := s.splitOn ","
  if items.length > 15 then throw "At most 15 ports are possible in one list."
  let mut out := []
  for item in items do
    let i ← portRange item
    out := out ++ minusUnion [i] out
  return out

/-- Whether the name of an interface fits a pattern, in which a final `+` stands for any rest. The
name may itself be a pattern, which stands for the interfaces that only this pattern describes. -/
private def fits (pattern name : String) : Bool :=
  if pattern.endsWith "+" then
    pattern == "+" || (name != "" &&
      ((name.dropSuffix "+").toString.startsWith (pattern.dropSuffix "+").toString))
  else pattern == name

/-- The states of a connection whose first packet is looked at. `none` means unknown. -/
private def stateHolds (s : String) : Except String (Option Bool) := do
  let states := s.splitOn ","
  for state in states do
    unless ["NEW", "ESTABLISHED", "RELATED", "INVALID", "UNTRACKED", "SNAT", "DNAT"].contains state do
      throw s!"Unknown connection state {quote state}."
  if states.contains "NEW" then return some true
  if states.contains "SNAT" || states.contains "DNAT" then return none
  return some false

/-- `--tcp-flags`, for a packet with only SYN set. -/
private def flagsHold (mask flags : String) : Except String Bool := do
  let all := ["SYN", "ACK", "FIN", "RST", "URG", "PSH"]
  let set (s : String) : Except String (List String) := do
    if s == "ALL" then return all
    if s == "NONE" then return []
    let names := s.splitOn ","
    if names.all all.contains then return names else throw s!"Unknown TCP flags {quote s}."
  let mask ← set mask
  let flags ← set flags
  return all.all fun f => (mask.contains f && f == "SYN") == flags.contains f

private def Draft.require (d : Draft) (m : Matcher) : Draft := { d with matcher := d.matcher.inter m }

/-- Notes a condition outside the model. -/
private def Draft.leaveOpen (d : Draft) (negated : Bool) (text : String) : Draft :=
  { d with unknown := d.unknown ++ [if negated then s!"! {text}" else text] }

private def Draft.excluded (d : Draft) (why : Skip) (holds : Bool) : Draft :=
  if holds || d.never.isSome then d else { d with never := some why }

private def Draft.apply (d : Draft) (input output : String) (negated : Bool) :
    Opt → List String → Except String Draft
  | .source, [s] => return d.require { everything with source := ← addresses s }
  | .destination, [s] => return d.require { everything with destination := ← addresses s }
  | .sourceRange, [s] =>
    return d.require { everything with source := set everyAddress [← addressRange d.family s] }
  | .destinationRange, [s] =>
    return d.require { everything with destination := set everyAddress [← addressRange d.family s] }
  | .protocol, [s] => do
    let number? := (protocolNumbers.lookup s).or ((parseDecimal 3 s).filter (· ≤ maxProtocol))
    let every : List Interval := [⟨0, maxProtocol⟩]
    if s == "all" || number? == some 0 then
      return d.require { everything with protocols := set every every }
    match number? with
    | some n => return d.require { everything with protocols := set every [.single n] }
    | none => throw s!"Unknown protocol {quote s}."
  | .sourcePort, [s] =>
    return d.require { everything with sourcePorts := set everyPort [← portRange s] }
  | .destinationPort, [s] =>
    return d.require { everything with destinationPorts := set everyPort [← portRange s] }
  | .sourcePorts, [s] =>
    return d.require { everything with sourcePorts := set everyPort (← portList s) }
  | .destinationPorts, [s] =>
    return d.require { everything with destinationPorts := set everyPort (← portList s) }
  | .input, [s] => return d.excluded .interface (fits s input != negated)
  | .output, [s] => return d.excluded .interface (fits s output != negated)
  | .state, [s] => do
    match ← stateHolds s with
    | some holds => return d.excluded .state (holds != negated)
    | none => return d.leaveOpen negated s!"--ctstate {s}"
  | .flags, [mask, flags] => return d.excluded .state ((← flagsHold mask flags) != negated)
  | .syn, _ => return d.excluded .state (!negated)
  -- The first packet is taken to be complete.
  | .fragment, _ => return d.excluded .state negated
  | .icmpType, [s] =>
    return if s == "any" && !negated then d else d.leaveOpen negated s!"--icmp-type {s}"
  | .icmpv6Type, [s] => return d.leaveOpen negated s!"--icmpv6-type {s}"
  | .module, [s] => return if knownModules.contains s then d else d.leaveOpen negated s!"-m {s}"
  | .jump, [s] => target s false
  | .goto, [s] => target s true
  | .comment, _ | .counters, _ => return d
  | _, _ => throw "An option has the wrong number of values."
where
  everything : Matcher := .everything d.family.only
  everyAddress : List Interval := [d.family.addresses]
  /-- A condition on one field, or its negation. -/
  set (every is : List Interval) : List Interval := if negated then minusUnion every is else is
  addresses (s : String) : Except String (List Interval) := return set everyAddress [← address d.family s]
  target (s : String) (goto : Bool) : Except String Draft := do
    if d.target.isSome then throw "A rule can only have one target."
    return { d with target := some (s, goto) }

/-- Reads the options of a rule from left to right. -/
private def readRule (input output : String) (d : Draft) (negated : Bool) :
    List String → Except String Draft
  | [] => if negated then throw "'!' must be followed by an option." else return d
  | w :: rest =>
    if w == "!" then
      if negated then throw "'!' appears twice." else readRule input output d true rest
    else match Opt.ofWord w with
      | some (opt, arity) => do
        let values := rest.take arity
        if values.length < arity || (opt matches .jump | .goto && values.any (·.startsWith "-")) then
          throw s!"The option {quote w} needs a value."
        readRule input output (← d.apply input output negated opt values) false (rest.drop arity)
      | none =>
        -- After the target come its own options, which do not affect the decision.
        if d.target.isSome then readRule input output d false rest
        else if w.startsWith "-" || !d.unknown.isEmpty then
          readRule input output (d.leaveOpen negated w) false rest
        else throw s!"Unexpected text {quote w}."
termination_by ws => ws.length
decreasing_by all_goals simp only [List.length_cons, List.length_drop]; omega

/-- Ports are only modelled for TCP and UDP. -/
private def Draft.finish (d : Draft) : Draft :=
  let m := d.matcher
  let ported := m.protocols == [.single Protocol.tcp] || m.protocols == [.single Protocol.udp]
  if ported || (m.sourcePorts == everyPort && m.destinationPorts == everyPort) then d
  else
    let text (is : List Interval) : String := ",".intercalate (is.map fun i => s!"{i.lo}:{i.hi}")
    { d.leaveOpen false s!"--sports {text m.sourcePorts} --dports {text m.destinationPorts}" with
      matcher := { m with sourcePorts := everyPort, destinationPorts := everyPort } }

/-! ## Chains -/

/-- Targets that let the packet go on to the next rule. -/
private def passingTargets : List String := [
  "LOG", "NFLOG", "ULOG", "AUDIT", "MARK", "CONNMARK", "SECMARK", "CONNSECMARK", "TCPMSS",
  "TCPOPTSTRIP", "TOS", "DSCP", "TTL", "HL", "ECN", "CHECKSUM", "CLASSIFY", "SET", "TRACE", "CT",
  "NOTRACK", "LED", "RATEEST", "TEE", "HMARK", "IDLETIMER"]

/-- Targets that leave the decision to something else, such as a program. -/
private def openTargets : List String := ["NFQUEUE", "QUEUE", "SYNPROXY", "TARPIT"]

private structure Build where
  /-- Rules visited so far. Also numbers the conditions outside the model. -/
  visited : Nat := 0
  lines : Std.HashMap String Nat := {}
  skipped : Std.HashMap Nat Skip := {}
  /-- Lines with a rule that decides. -/
  deciding : List Nat := []

/-- An identifier made from the name of a chain and the position that iptables shows. -/
private def ruleId (chain : String) (position : Nat) : String :=
  let safe := (chain.take 40).toString.map fun c =>
    if c.isAlphanum || c == '-' || c == '_' || c == '.' then c else '_'
  s!"{safe}-{position}"

private def shorten (length : Nat) (s : String) : String :=
  if s.length ≤ length then s else (s.take (length - 1)).toString ++ "…"

private def printable (s : String) : String :=
  s.map fun c => if c.toNat < 0x20 || c.toNat == 0x7f then ' ' else c

/-- The text of a rule and the calls that lead to it. -/
private def describe (text : String) (calls : List String) : String :=
  let via := if calls.isEmpty then "" else s!" (via {", ".intercalate calls.reverse})"
  let room := Limits.descriptionLength - via.length
  shorten Limits.descriptionLength (shorten room (printable text) ++ via)

/-- Shortens the text of a condition. The hash keeps different long texts apart. -/
private def shortenCondition (s : String) : String :=
  if s.length ≤ Limits.descriptionLength then s
  else s!"{s.take (Limits.descriptionLength - 24)}… #{s.hash}"

private def build (rs : Ruleset) (family : Family) (input output : String) :
    Nat → (path calls : List String) → (chain : String) → StateT Build (Except Issue) Chain
  | 0, _, _, _ => throw { kind := .semantic, code := "too_complex"
                          message := s!"Chains call each other more than {maxDepth} levels deep." }
  | depth + 1, path, calls, chain => do
    let mut steps : Array (Chain → Chain) := #[]
    let mut position := 0
    for line in rs.chains[chain]?.getD #[] do
      position := position + 1
      let id := ruleId chain position
      modify fun s => { s with visited := s.visited + 1, lines := s.lines.insert id line.number }
      let number := (← get).visited
      if number > maxVisited then
        throw { kind := .semantic, code := "too_complex"
                message := s!"Following all calls visits more than {maxVisited} rules." }
      let fail {α : Type} (code message : String) : StateT Build (Except Issue) α :=
        throw (problem line.number code message)
      let draft ← match readRule input output { family } false line.words with
        | .ok d => pure d.finish
        | .error message => fail "invalid_rule" message
      let skip (why : Skip) : StateT Build (Except Issue) Unit :=
        modify fun s => { s with skipped := s.skipped.insert line.number why }
      -- The target is checked even if the rule is left out.
      let name := (draft.target.map (·.1)).getD ""
      let goto := (draft.target.map (·.2)).getD false
      let isChain := rs.chains.contains name
      unless name.isEmpty || isChain || ["ACCEPT", "DROP", "REJECT", "RETURN"].contains name ||
          passingTargets.contains name || openTargets.contains name do
        fail "unknown_target" s!"{quote name} is neither a chain nor a supported target."
      if goto && !isChain || builtinChains.contains name then
        fail "invalid_target" s!"{quote name} cannot be used as a target here."
      if let some why := draft.never then
        skip why
        continue
      let whole := printable line.text
      let c : Condition := {
        matcher := draft.matcher, text := printable (" ".intercalate draft.unknown)
        unknown := if draft.unknown.isEmpty then none else some (2 * number) }
      let text := describe line.text calls
      let decides : StateT Build (Except Issue) Unit :=
        modify fun s => { s with deciding := line.number :: s.deciding }
      if isChain then
        if path.contains name then
          fail "chain_loop" s!"The chain {quote name} calls itself."
        let body ← build rs family input output depth (name :: path) (id :: calls) name
        steps := steps.push fun rest =>
          .call c body (if goto then .leave { c with text := whole } rest else rest)
      else match name with
        | "ACCEPT" =>
          decides
          steps := steps.push (.decide c .allow id text)
        | "DROP" | "REJECT" =>
          decides
          steps := steps.push (.decide c .deny id text)
        | "RETURN" => steps := steps.push (.leave { c with text := whole })
        | _ =>
          if openTargets.contains name then
            decides
            let either (n : Nat) (outcome : String) : Condition :=
              { matcher := draft.matcher, unknown := some n, text := s!"{whole} {outcome}" }
            steps := steps.push fun rest =>
              .decide (either (2 * number) "accepts") .allow id text
                (.decide (either (2 * number + 1) "drops") .deny id text rest)
          else skip .effect
    return steps.foldr (fun step rest => step rest) .done

/-! ## Policies -/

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
private def serviceQueries (family : Family) : List Query :=
  Analyze.sensitiveServices.map fun (port, service) => {
    id := (service.map fun c => if c == ' ' then '-' else c).toLower
    description := s!"{service} (TCP port {port}) from public addresses"
    matcher := { Matcher.everything family.only with
      protocols := [.single Protocol.tcp], source := publicAddresses family
      destinationPorts := [.single port] } }

/-- Interfaces named by the rules, in order of appearance. -/
private def interfacesOf (rs : Ruleset) (order : List String) : List String := Id.run do
  let mut out := #[]
  for chain in order do
    for line in rs.chains[chain]?.getD #[] do
      for (option, name) in line.words.zip (line.words.drop 1) do
        if ["-i", "-o", "--in-interface", "--out-interface"].contains option then
          unless out.contains name || name == "+" || name.length > maxInterface do
            out := out.push name
  return out.toList

/-- Whether an interface probably leads to the outside. -/
private def looksExternal (name : String) : Bool :=
  ["eth", "en", "wl", "ww", "ppp", "bond", "venet"].any (name.startsWith ·)

private def lineList (lines : List Nat) : String :=
  let shown := ", ".intercalate ((lines.take 3).map toString)
  let more := if lines.length > 3 then s!" and {lines.length - 3} more" else ""
  s!"{if lines.length = 1 then "line" else "lines"} {shown}{more}"

/-- The name of the command that manages the rules. -/
private def command : Family → String
  | .ipv4 => "iptables"
  | .ipv6 => "ip6tables"

private def describePolicy (family : Family) (chain input output : String) (ignored : List String)
    (skipped : List (Nat × Skip)) (conditional : Bool) : String :=
  let named (s : String) := if s.isEmpty then "an interface no rule names" else s
  let scope := match chain with
    | "INPUT" => s!"New {family.name} connections to this host that arrive on {named input}."
    | "OUTPUT" => s!"New {family.name} connections from this host that leave on {named output}."
    | _ => s!"New {family.name} connections through this host, from {named input} to {named output}."
  let part (why : Skip) (what : String) : List String :=
    match (skipped.filter (·.2 = why)).map (·.1) with
    | [] => []
    | lines => [s!"{what} ({lineList lines})"]
  let left := part .state "for packets that open no connection" ++
    part .interface "for other interfaces" ++ part .effect "without a decision" ++
    part .unreachable "that no packet reaches"
  shorten Limits.descriptionLength <| scope ++ s!" From the {command family} chain {chain}." ++
    (if left.isEmpty then "" else s!" Left out: rules {", ".intercalate left}.") ++
    (if conditional then " Conditional rules have conditions that cannot be analyzed." else "") ++
    (if ignored.isEmpty then "" else s!" Not read: {", ".intercalate ignored}.") ++
    (if chain == "OUTPUT" then "" else " Queries: what public addresses can reach.")

/-- Makes identifiers unique. A rule appears once per call of its chain, or in several parts. -/
private def uniqueIds (rules : List Rule) : List Rule := Id.run do
  let mut seen : Std.HashMap String Nat := {}
  let mut out := #[]
  for r in rules do
    let n := seen.getD r.id 0 + 1
    seen := seen.insert r.id n
    out := out.push (if n = 1 then r else { r with id := s!"{r.id}.{n}" })
  return out.toList

private def interface (name : String) : Except Issue String :=
  if name.length ≤ maxInterface && name.all fun c => c.toNat > 0x20 && c.toNat != 0x7f then
    return name
  else throw { kind := .schema, code := "invalid_interface"
               message := s!"Interface names have at most {maxInterface} characters." }

/-- Imports one chain. The result always decodes: `Decode` has the last word on size. -/
def read (text : String) (selection : Selection := {}) : Except (Array Issue) Imported :=
  Except.mapError (#[·]) do
    if text.utf8ByteSize > Limits.bytes then
      throw { kind := .syntax, code := "document_too_large"
              message := s!"Documents have at most {Limits.bytes} bytes." }
    let parts := parts (text.splitOn "\n")
    let marked := [Family.ipv4, .ipv6].filter fun f => parts.any (·.2 = some f)
    let families := if marked.isEmpty then [.ipv4, .ipv6] else marked
    let family := selection.family.getD (families.headD .ipv4)
    unless families.contains family do
      throw { kind := .semantic, code := "no_rules_for_family"
              message := s!"The text has no {family.name} rules." }
    let rs ← readLines (linesOf family parts)
    let chains := rs.builtin.map (·.1)
    let chain := selection.chain.getD <|
      (chains.find? fun c => (rs.chains[c]?.getD #[]).size > 0).getD (chains.headD "INPUT")
    let some defaultAction := rs.builtin.lookup chain
      | throw { kind := .semantic, code := "unknown_chain"
                message := s!"{quote chain} is not a built-in chain of this text." }
    let interfaces := interfacesOf rs (chain :: (rs.chains.keys.filter (· != chain)).mergeSort)
    let external := (interfaces.find? looksExternal).getD ""
    let input ← interface <| if chain == "OUTPUT" then "" else selection.input.getD external
    let output ← interface <| if chain == "INPUT" then "" else selection.output.getD <|
      if chain == "OUTPUT" then external
      else (interfaces.find? fun i => i != input && i != "lo").getD ""
    let (tree, state) ← (build rs family input output maxDepth [chain] [] chain).run {}
    let flat := (tree.toRules family.only).map fun r => { r with condition := shortenCondition r.condition }
    if flat.length > Limits.rules then
      throw { kind := .semantic, code := "too_complex"
              message := s!"The chain expands to {flat.length} rules; at most {Limits.rules} are \
                allowed." }
    let lines := flat.map fun r => state.lines.getD r.id 0
    let present : Std.HashSet Nat := .ofList lines
    let lost := (state.deciding.filter (!present.contains ·)).map (·, Skip.unreachable)
    let skipped := (state.skipped.insertMany lost).toList.mergeSort (·.1 ≤ ·.1)
    let policy : Policy := {
      name := s!"{command family} {chain}"
      families := family.only
      description := describePolicy family chain input output rs.ignored skipped (flat.any (·.conditional))
      defaultAction, rules := uniqueIds flat, invariants := [], isPartial := true
      zones := if chain == "OUTPUT" then [] else
        [{ name := "public", trust := .untrusted, addresses := publicAddresses family }]
      queries := if chain == "OUTPUT" then [] else serviceQueries family }
    if let .error issues := decodePolicy (Export.policy policy) then
      throw { kind := .semantic, code := "too_complex"
              message := (issues[0]?.map (·.message)).getD "The chain is too complex." }
    return { families, family, chains, interfaces, chain, input, output, policy, lines, skipped }

end ConfigGuard.Iptables
