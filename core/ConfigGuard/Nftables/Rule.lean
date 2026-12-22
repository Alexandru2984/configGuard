import ConfigGuard.Nftables.Text

/-!
# Rules of nftables

Decides what a rule means for new connections on the chosen interfaces. The language of nftables is
large, so this module knows the expressions that a `Matcher` can stand for and treats all others as
conditions outside the model. It never guesses where such an expression ends: if that is not clear,
the condition takes up the rest of the rule except for the verdict.
-/

namespace ConfigGuard.Nftables

open Import

/-! ## Expressions -/

/-- What an expression looks at. -/
private inductive Key
  | address (family : Family) (destination : Bool)
  | protocol (family : Option Family)
  /-- The header behind the fixed one of IPv6, which is not always the protocol. -/
  | nextHeader
  /-- A port of one protocol, or of any with `th`. -/
  | port (protocol : Option Nat) (destination : Bool)
  | interface (output : Bool)
  | family
  | state
  | flags
  /-- Something outside the model, for packets of a family and a protocol. -/
  | other (family : Option Family := none) (protocol : Option Nat := none)
deriving DecidableEq, Repr

/-- The packets that have what the key looks at. `nft` adds this condition to the rule. -/
private def Key.needs : Key → Option Family × Option Nat
  | .address f _ => (some f, none)
  | .protocol f => (f, none)
  | .nextHeader => (some .ipv6, none)
  | .port p _ => (none, p)
  | .flags => (none, some Protocol.tcp)
  | .other f p => (f, p)
  | _ => (none, none)

private def metaKey : String → Key
  | "l4proto" => .protocol none
  | "nfproto" | "protocol" => .family
  | "iifname" | "iif" => .interface false
  | "oifname" | "oif" => .interface true
  | _ => .other

/-- Words that `nft` also accepts without `meta`. -/
private def metaWords : List String := ["iifname", "iif", "oifname", "oif", "mark", "skuid", "skgid",
  "pkttype", "iifgroup", "oifgroup", "iiftype", "oiftype", "rtclassid", "cpu", "cgroup"]

/-- `fib saddr . iif oif`: the fields, and what is looked up. -/
private def afterFib : List Tok → Option (List Tok)
  | .word _ :: .word "." :: rest => afterFib rest
  | .word _ :: .word result :: rest =>
    if ["type", "oif", "oifname", "check"].contains result then some rest else none
  | _ => none

private def readKey (toks : List Tok) : Option (Key × List Tok) :=
  match toks with
  | .word "fib" :: rest => (afterFib rest).map (.other, ·)
  | .word a :: .word b :: rest =>
    let ported (protocol : Option Nat) (others : List String) : Option (Key × List Tok) :=
      if b == "sport" then some (.port protocol false, rest)
      else if b == "dport" then some (.port protocol true, rest)
      else if others.contains b then some (.other none protocol, rest) else none
    let unknown (known : List String) (key : Key) : Option (Key × List Tok) :=
      if known.contains b then some (key, rest) else none
    let foreign (protocol : Nat) : Option (Key × List Tok) :=
      unknown ["sport", "dport"] (.other none (some protocol))
    match a, b with
    | "ip", "saddr" => some (.address .ipv4 false, rest)
    | "ip", "daddr" => some (.address .ipv4 true, rest)
    | "ip", "protocol" => some (.protocol (some .ipv4), rest)
    | "ip6", "saddr" => some (.address .ipv6 false, rest)
    | "ip6", "daddr" => some (.address .ipv6 true, rest)
    | "ip6", "nexthdr" => some (.nextHeader, rest)
    | "tcp", "flags" => some (.flags, rest)
    | "ct", "state" => some (.state, rest)
    | "ip", _ => unknown ["dscp", "ecn", "length", "id", "frag-off", "ttl", "checksum", "hdrlength",
        "version"] (.other (some .ipv4))
    | "ip6", _ => unknown ["dscp", "ecn", "length", "flowlabel", "hoplimit", "version"] (.other (some .ipv6))
    | "tcp", _ => ported (some Protocol.tcp) ["sequence", "ackseq", "doff", "window", "checksum", "urgptr"]
    | "udp", _ => ported (some Protocol.udp) ["length", "checksum"]
    | "th", _ => ported none []
    | "sctp", _ => foreign 132
    | "dccp", _ => foreign 33
    | "udplite", _ => foreign 136
    | "icmp", _ => unknown ["type", "code", "checksum", "id", "sequence", "mtu", "gateway"]
        (.other (some .ipv4) (some Protocol.icmp))
    | "icmpv6", _ => unknown ["type", "code", "checksum", "id", "sequence", "mtu", "max-delay", "taddr",
        "daddr", "parameter-problem", "packet-too-big"] (.other (some .ipv6) (some Protocol.icmpv6))
    | "ct", _ => unknown ["mark", "status", "direction", "helper", "expiration", "zone", "label", "secmark",
        "id", "bytes", "packets", "avgpkt"] .other
    | "ether", _ => unknown ["saddr", "daddr", "type"] .other
    | "vlan", _ => unknown ["id", "type", "pcp", "dei", "cfi"] .other
    | "socket", _ => unknown ["transparent", "wildcard", "mark"] .other
    | "meta", _ => some (metaKey b, rest)
    | _, _ => if metaWords.contains a then some (metaKey a, .word b :: rest) else none
  | .word a :: rest => if metaWords.contains a then some (metaKey a, rest) else none
  | _ => none

/-- Several keys, separated by dots. -/
private def readKeys : Nat → List Tok → Option (List Key × List Tok)
  | 0, _ => none
  | fuel + 1, toks => do
    let (key, rest) ← readKey toks
    match rest with
    | .word "." :: rest =>
      let (keys, rest) ← readKeys fuel rest
      return (key :: keys, rest)
    | _ => return ([key], rest)

/-! ## Conditions -/

/-- What the conditions are judged by. -/
structure Env where
  family : Family
  /-- The hook. Packets that arrive for this host have no output interface, and the other way around. -/
  hook : String
  input : String
  output : String
  sets : Std.HashMap String Content
  /-- The identifier of the rule. -/
  rule : String := ""

/-- What a condition comes to for new connections on the chosen interfaces. -/
private inductive Fact
  | never (why : Skip)
  /-- One of the cases. The flag tells that a part of it is outside the model. -/
  | cases (list : List (Matcher × Bool))

def Env.all (env : Env) : Matcher := .everything env.family.only

/-- The same values as sorted intervals that do not touch. -/
private def merged (is : List Interval) : List Interval :=
  ((is.mergeSort (·.lo ≤ ·.lo)).foldl (init := []) fun out i =>
    match out with
    | last :: rest => if i.lo ≤ last.hi + 1 then ⟨last.lo, max last.hi i.hi⟩ :: rest else i :: out
    | [] => [i]).reverse

/-- The values between sorted intervals. -/
private def gaps (every : Interval) : List Interval → List Interval
  | [] => if every.lo ≤ every.hi then [every] else []
  | i :: is => (if every.lo < i.lo then [⟨every.lo, i.lo - 1⟩] else []) ++ gaps ⟨i.hi + 1, every.hi⟩ is

/-- Pieces that are short enough for a list in a policy. -/
private def pieces (is : List Interval) : List (List Interval) :=
  go is.length is
where
  go : Nat → List Interval → List (List Interval)
    | _, [] => []
    | 0, _ => []
    | fuel + 1, is => is.take Limits.listEntries :: go fuel (is.drop Limits.listEntries)

private def textOf (part : List Tok) : String :=
  match part with
  | [.word s] | [.str s] => s
  | _ => render part

private def address (family : Family) (s : String) : Except String Interval := do
  if let some c := (Prefix.parse s).filter (·.family = family) then return c.toInterval
  if let some (lo, hi) := Address.parseRange s then
    if lo ≤ hi && Address.family lo = family then return ⟨lo, hi⟩
  throw s!"{quote s} is not an {family.name} address, prefix or range."

/-- A number or a range of numbers. -/
private def numbers (digits most : Nat) (s : String) : Option Interval := do
  let number (s : String) : Option Nat := (parseDecimal digits s).filter (· ≤ most)
  match s.splitOn "-" with
  | [a] => return .single (← number a)
  | [a, b] =>
    let lo ← number a
    let hi ← number b
    if lo ≤ hi then return ⟨lo, hi⟩ else none
  | _ => none

private def port (s : String) : Except String Interval :=
  match numbers 5 maxPort s with
  | some i => return i
  | none => throw s!"{quote s} is not a port or a range of ports. Names of services are not read."

private def protocolRange (s : String) : Except String Interval :=
  match (protocolNumbers.lookup s).map .single |>.or (numbers 3 maxProtocol s) with
  | some i => return i
  | none => throw s!"Unknown protocol {quote s}."

/--
Whether a name in a rule stands for an interface. A final `*` stands for any rest. The interface may
itself be such a pattern, which stands for the interfaces that only this pattern describes.
-/
def names (pattern : String) (interface : String) : Option Bool :=
  -- Escapes, and the numbers that `nft` prints for interfaces that are gone.
  if pattern.contains '\\' || pattern.all (·.isDigit) then none
  else if pattern.endsWith "*" then
    let start := (pattern.dropEnd 1).toString
    some (interface != "" &&
      (if interface.endsWith "*" then (interface.dropEnd 1).toString else interface).startsWith start)
  else some (pattern == interface)

private def flagBits : List (String × Nat) := [("fin", 1), ("syn", 2), ("rst", 4), ("psh", 8), ("ack", 16),
  ("urg", 32), ("ecn", 64), ("cwr", 128)]

/-- TCP flags such as `(fin | syn)` or `syn,ack`. -/
def readFlags (toks : List Tok) : Option (Nat × List Tok) := do
  match toks with
  | .sym '(' :: rest =>
    let (bits, rest) ← list 0 rest
    match rest with
    | .sym ')' :: rest => return (bits, rest)
    | _ => none
  | _ => list 0 toks
where
  list (bits : Nat) : List Tok → Option (Nat × List Tok)
    | .word s :: rest => do
      let bit ← (flagBits.lookup s).or (if s == "0x0" then some 0 else s.toNat?.filter (· < 256))
      match rest with
      | .sym '|' :: rest | .sym ',' :: rest => list (bits ||| bit) rest
      | _ => return (bits ||| bit, rest)
    | _ => none

/-- The flags of the first packet of a connection, without and with a request to use ECN. -/
private def flagsHold (test : Nat → Bool) : Option Bool :=
  match test 2, test (2 + 64 + 128) with
  | true, true => some true
  | false, false => some false
  | _, _ => none

private def Env.required (env : Env) (key : Key) : Matcher :=
  match key.needs.2 with
  | some protocol => { env.all with protocols := [.single protocol] }
  | none => env.all

/-- A condition whose answer is known, or unknown, for all packets that have the key. -/
private def Env.answer (env : Env) (key : Key) (why : Skip) (negated : Bool) : Option Bool → Fact
  | some holds => if holds != negated then .cases [(env.required key, false)] else .never why
  | none => .cases [(env.required key, true)]

/-- Whether a key has one of the values, or none of them. Without values, these are not known. -/
private def Env.judge (env : Env) (key : Key) (negated : Bool) (values : Option (List (List Tok))) :
    Except String Fact := do
  if let some family := key.needs.1 then
    if family != env.family then return .never .family
  let some values := values | return env.answer key .state negated none
  let choose (every : Interval) (is : List Interval) : List (List Interval) :=
    pieces (if negated then gaps every (merged is) else merged is)
  if key == .flags then
    let bits ← values.mapM fun part => match readFlags part with
      | some (bits, []) => return bits
      | _ => throw s!"Unknown TCP flags {quote (render part)}."
    return env.answer key .state negated (flagsHold bits.contains)
  let values := values.map textOf
  match key with
  | .address _ destination =>
    let is := choose env.family.addresses (← values.mapM (address env.family))
    return .cases <| is.map fun is =>
      (if destination then { env.all with destination := is } else { env.all with source := is }, false)
  | .protocol _ =>
    let is := choose ⟨0, maxProtocol⟩ (← values.mapM protocolRange)
    return .cases (is.map fun is => ({ env.all with protocols := is }, false))
  | .nextHeader =>
    -- Extension headers can come first, so the protocol alone does not decide.
    let is ← values.mapM protocolRange
    let final := !negated && is.all fun i =>
      [Protocol.tcp, Protocol.udp, Protocol.icmpv6].any (i == .single ·)
    return .cases [(if final then { env.all with protocols := merged is } else env.all, true)]
  | .port protocol destination =>
    let ported := match protocol with
      | some protocol => [.single protocol]
      | none => [.single Protocol.tcp, .single Protocol.udp]
    let is := choose ⟨0, maxPort⟩ (← values.mapM port)
    let known := is.map fun is =>
      let m := { env.all with protocols := ported }
      (if destination then { m with destinationPorts := is } else { m with sourcePorts := is }, false)
    let others := if protocol.isSome then [] else
      [({ env.all with protocols := gaps ⟨0, maxProtocol⟩ ported }, true)]
    return .cases (known ++ others)
  | .interface output =>
    if env.hook == (if output then "input" else "output") then
      return if negated then .cases [(env.all, true)] else .never .interface
    let interface := if output then env.output else env.input
    let answers := values.map (names · interface)
    let holds := if answers.contains (some true) then some true
      else if answers.contains none then none else some false
    return env.answer key .interface negated holds
  | .family =>
    let own := match env.family with
      | .ipv4 => ["ipv4", "ip"]
      | .ipv6 => ["ipv6", "ip6"]
    return env.answer key .family negated (some (values.any own.contains))
  | .state =>
    for value in values do
      unless ["new", "established", "related", "invalid", "untracked"].contains value do
        throw s!"Unknown connection state {quote value}."
    return env.answer key .state negated (some (values.contains "new"))
  | .flags | .other .. => return env.answer key .state negated none

/-- Both facts at once. -/
private def Fact.and : Fact → Fact → Fact
  | .never why, _ | _, .never why => .never why
  | .cases a, .cases b => .cases <| (a.flatMap fun (m, u) => b.map fun (n, v) =>
      (m.inter n, u || v)).filter (·.1.possible)

/-- Whether the keys together have one of the entries, or none of them. -/
private def Env.judgeAll (env : Env) (keys : List Key) (negated : Bool)
    (elements : Option (List Element)) : Except String Fact := do
  match keys, elements with
  | [key], none => env.judge key negated none
  | [key], some elements =>
    env.judge key negated (some (← elements.mapM fun e => match e.parts with
      | [part] => return part
      | _ => throw "An entry of a set has the wrong number of values."))
  | _, _ =>
    let unknown ← keys.foldlM (init := Fact.cases [(env.all, true)]) fun fact key =>
      return fact.and (← env.judge key false none)
    let some elements := elements | return unknown
    let facts ← elements.mapM fun e => do
      if e.parts.length != keys.length then throw "An entry of a set has the wrong number of values."
      (keys.zip e.parts).foldlM (init := Fact.cases [(env.all, false)]) fun fact (key, part) =>
        return fact.and (← env.judge key false (some [part]))
    if negated then return unknown
    let possible := facts.flatMap fun | .cases list => list | .never _ => []
    match possible, facts with
    | [], .never why :: _ => return .never why
    | _, _ => return .cases possible

/-! ## Rules -/

inductive Verdict
  | accept
  | drop
  /-- Goes back to the calling chain. -/
  | back
  /-- Goes on with the next rule. -/
  | pass
  | jump (chain : String)
  | goto (chain : String)
  /-- A program accepts or drops the packet. -/
  | queue
  /-- An entry that is not known decides, which can also go back to the calling chain. -/
  | open
deriving Repr, DecidableEq

/-- A rule while it is read. -/
structure Draft where
  /-- The packets that it is about, each with the conditions outside the model as written. -/
  cases : List (Matcher × List String)
  /-- Set when a condition is false for new connections on the chosen interfaces. -/
  never : Option Skip := none

/-- Most cases of a rule. With more, a condition counts as unknown. -/
private def maxCases : Nat := 1024

private def Draft.and (d : Draft) (text : String) : Fact → Draft
  | .never why => { d with never := d.never.or (some why) }
  | .cases list =>
    if d.cases.length * list.length > maxCases then
      { d with cases := d.cases.map fun (m, texts) => (m, texts ++ [text]) }
    else
      { d with cases := (d.cases.flatMap fun (m, texts) => list.map fun (n, unknown) =>
          (m.inter n, if unknown then texts ++ [text] else texts)).filter (·.1.possible) }

/-- What a rule does: a verdict for each case. -/
abbrev Ruling := List (Draft × Verdict)

/-- The verdict that the rest of a rule consists of. -/
private def verdictOf : List Tok → Option Verdict
  | [.word "accept"] => some .accept
  | [.word "drop"] | .word "reject" :: _ => some .drop
  | [.word "return"] => some .back
  | [.word "continue"] => some .pass
  | [.word "jump", .word chain] => some (.jump chain)
  | [.word "goto", .word chain] => some (.goto chain)
  | .word "queue" :: _ | .word "synproxy" :: _ => some .queue
  | [.word "xt", .word "target", .str name] =>
    if name == "REJECT" then some .drop
    else if passingTargets.contains name then some .pass
    else if openTargets.contains name then some .queue else none
  | [.word "vmap", .word _] => some .open
  | .word "vmap" :: .sym '{' :: rest => if (rest.idxOf (.sym '}')) + 1 = rest.length then some .open else none
  | _ => none

/-- `reject` answers in a way that not every packet allows, which `nft` adds as a condition. -/
private def Env.answers (env : Env) (d : Draft) : List Tok → Draft
  | .word "reject" :: .word "with" :: .word kind :: _ =>
    let only (key : Key) : Draft := match env.judge key false none with
      | .ok (.never why) => d.and "" (.never why)
      | _ => d.and "" (.cases [(env.required key, false)])
    match kind with
    | "tcp" => only .flags
    | "icmp" => only (.other (some .ipv4))
    | "icmpv6" => only (.other (some .ipv6))
    | _ => d
  | _ => d

/-- Splits at the brace that closes the first one. -/
private def braces (toks : List Tok) : Option (List Tok × List Tok) :=
  match toks with
  | .sym '{' :: rest =>
    let inside := rest.takeWhile (· != .sym '}')
    if inside.length < rest.length && !inside.contains (.sym '{') then
      some (inside, rest.drop (inside.length + 1)) else none
  | _ => none

/--
Leaves everything up to the verdict open. This is for expressions whose end is not known, and it
fails if there is no verdict at the end.
-/
private def leaveOpen (env : Env) (d : Draft) (toks : List Tok) : Except String Ruling :=
  go 0 [] toks
where
  go (depth : Nat) (before : List Tok) : List Tok → Except String Ruling
    | [] => throw s!"{quote (render toks)} is not supported."
    | t :: rest =>
      match (if depth = 0 && !before.isEmpty then verdictOf (t :: rest) else none) with
      | some verdict =>
        let text := render (before.dropWhile (· == .word "counter")).reverse
        return [((env.answers d (t :: rest)).and text (.cases [(env.all, true)]), verdict)]
      | none =>
        let depth := if t == .sym '{' then depth + 1 else if t == .sym '}' then depth - 1 else depth
        go depth (t :: before) rest

/-- Skips the options of `log`. -/
private def afterLog : Nat → List Tok → List Tok
  | 0, toks => toks
  | fuel + 1, toks => match toks with
    | .word "flags" :: .word "tcp" :: .word _ :: .sym ',' :: .word _ :: rest
    | .word "flags" :: .word "tcp" :: .word _ :: rest
    | .word "flags" :: .word "ip" :: .word _ :: rest => afterLog fuel rest
    | .word option :: _ :: rest =>
      if ["prefix", "level", "flags", "group", "snaplen", "queue-threshold"].contains option then
        afterLog fuel rest
      else toks
    | _ => toks

private def isOperator (t : Tok) : Bool :=
  t == .sym '|' || ["&", "^", "<<", ">>", "and", "or", "xor"].any (t == .word ·)

/-- Skips a value that a rule computes, to note it somewhere. -/
private def afterValue : Nat → List Tok → Option (List Tok)
  | 0, _ => none
  | fuel + 1, toks => do
    let rest ← match toks with
      | .word "jhash" :: _ | .word "symhash" :: _ | .word "numgen" :: _ => none
      | .word "rt" :: .word _ :: rest => some rest
      | .sym '(' :: rest =>
        let inside := rest.takeWhile (· != .sym ')')
        some (rest.drop (inside.length + 1))
      | _ => ((readKey toks).map (·.2)).or <| match toks with
        | .word _ :: rest | .str _ :: rest => some rest
        | _ => none
    match rest with
    | .word "map" :: rest => ((braces rest).map (·.2)).or (some (rest.drop 1))
    | t :: more =>
      if isOperator t || t == .word "." || t == .sym ',' then afterValue fuel more else some rest
    | [] => some []

/-- The values behind an operator: entries, or `none` if they are not known. -/
private def Env.values (env : Env) (keys : List Key) (toks : List Tok) :
    Except String (Option (List Element) × String × List Tok) := do
  match toks with
  | .sym '{' :: _ =>
    let some (inside, rest) := braces toks | throw "A set in this rule cannot be read."
    let (elements, fixed) := readElements inside
    if elements.isEmpty then throw "A set in this rule is empty."
    return (if fixed && elements.length ≤ maxElements then some elements else none, "", rest)
  | .word w :: rest =>
    if let some name := w.dropPrefix? "@" then
      match env.sets[name.toString]? with
      | some (.known elements) => return (some elements, "", rest)
      | some (.varying remark) => return (none, remark, rest)
      | none => throw s!"The set {quote name.toString} is not in the table."
    else tuple
  | _ => tuple
where
  tuple : Except String (Option (List Element) × String × List Tok) := do
    let several := match keys with
      | [.state] | [.other ..] => true
      | _ => false
    let (parts, rest) ← split toks.length (.word ".") toks
    if parts.length > 1 || !several then return (some [{ parts }], "", rest)
    -- `established,related`, printed with `|` where it is compared exactly.
    let separator := if toks[1]? == some (.sym '|') then .sym '|' else .sym ','
    let (items, rest) ← split toks.length separator toks
    return (some (items.map fun item => { parts := [item] }), "", rest)
  split : Nat → Tok → List Tok → Except String (List (List Tok) × List Tok)
    | fuel + 1, separator, t :: rest => do
      unless t matches .word _ | .str _ do throw s!"Unexpected {quote (render [t])}."
      match rest with
      | next :: more =>
        if next == separator then
          let (parts, rest) ← split fuel separator more
          return ([t] :: parts, rest)
        else return ([[t]], rest)
      | [] => return ([[t]], [])
    | _, _, _ => throw "A value is missing."

/-- What stands behind `tcp flags`, unless it is a set. -/
private def readFlagTest (toks : List Tok) : Option (Option Bool × List Tok) := do
  let masked (equal : Bool) (rest : List Tok) (alone : Nat → Nat → Bool) :
      Option (Option Bool × List Tok) := do
    let (bits, rest) ← readFlags rest
    match rest with
    | .word "/" :: rest =>
      let (mask, rest) ← readFlags rest
      return (flagsHold fun f => (f &&& mask == bits) == equal, rest)
    | _ => return (flagsHold (alone bits), rest)
  match toks with
  | .word "&" :: rest =>
    let (mask, rest) ← readFlags rest
    match rest with
    | .word op :: rest =>
      let equal ← if op == "==" then some true else if op == "!=" then some false else none
      let (bits, rest) ← readFlags rest
      return (flagsHold fun f => (f &&& mask == bits) == equal, rest)
    | _ => none
  | .word "!" :: rest => masked true rest fun bits f => f &&& bits == 0
  | .word "==" :: rest => masked true rest fun bits f => f == bits
  | .word "!=" :: rest => masked false rest fun bits f => f != bits
  | _ => masked true toks fun bits f => f &&& bits != 0

/-- Ports by comparison, such as `> 1023`. -/
private def compared (op : String) (n : Nat) : Interval :=
  match op with
  | "<" => if n = 0 then ⟨1, 0⟩ else ⟨0, n - 1⟩
  | "<=" => ⟨0, n⟩
  | ">" => ⟨n + 1, maxPort⟩
  | _ => ⟨n, maxPort⟩

private def written (before after : List Tok) : String :=
  render (before.take (before.length - after.length))

/-- Most statements of a rule. Linux takes at most 128 expressions, and a statement
needs at least one. -/
def maxStatements : Nat := 256

/-- Reads the statements of a rule from left to right. -/
def readRule (env : Env) : Nat → Draft → List Tok → Except String Ruling
  | 0, _, _ => throw s!"The rule has more than {maxStatements} statements."
  | fuel + 1, d, toks => do
    let next := readRule env fuel
    -- Goes on behind a condition outside the model.
    let unknown (rest : List Tok) : Except String Ruling :=
      next (d.and (written toks rest) (.cases [(env.all, true)])) rest
    if !(toks matches .word "vmap" :: _) then
      if let some verdict := verdictOf toks then return [(env.answers d toks, verdict)]
    match toks with
    | [] => return [(d, .pass)]
    | .word "counter" :: .word "name" :: _ :: rest | .word "counter" :: rest
    | .word "last" :: rest
    | .word "continue" :: rest | .word "notrack" :: rest
    | .word "flow" :: .word _ :: .word _ :: rest => next d rest
    | .word "log" :: rest => next d (afterLog rest.length rest)
    | .word "limit" :: .word "rate" :: rest =>
      let rest := if rest.head? == some (.word "over") then rest.drop 1 else rest
      -- `10/second` or `10 mbytes/second`.
      let rest := match rest with
        | .word rate :: rest => if rate.contains '/' then rest else rest.drop 1
        | _ => rest
      unknown (if rest.head? == some (.word "burst") then rest.drop 3 else rest)
    -- `nft` does not print the options of these conditions, so equal texts can mean different ones.
    | .word "xt" :: .word "match" :: _ :: rest =>
      next (d.and s!"{written toks rest} in {env.rule}" (.cases [(env.all, true)])) rest
    | .word "limit" :: .word "name" :: _ :: rest
    | .word "ct" :: .word "count" :: .word "over" :: _ :: rest
    | .word "ct" :: .word "count" :: _ :: rest => unknown rest
    | .word "tcp" :: .word "option" :: _ :: _ :: .word "set" :: rest => assignment d rest next
    | .word command :: .word _ :: .sym '{' :: _ =>
      -- An entry that cannot be added ends the rule.
      match (if ["add", "update", "delete"].contains command then braces (toks.drop 2) else none) with
      | some (_, rest) => unknown rest
      | none => condition d toks next
    | _ => condition d toks next
where
  /-- What a rule notes somewhere has no effect here. -/
  assignment (d : Draft) (rest : List Tok) (next : Draft → List Tok → Except String Ruling) :
      Except String Ruling :=
    match afterValue rest.length rest with
    | some rest => next d rest
    | none => leaveOpen env d rest <|> return [(d, .pass)]
  condition (d : Draft) (toks : List Tok) (next : Draft → List Tok → Except String Ruling) :
      Except String Ruling := do
    if ["accept", "drop", "return", "jump", "goto"].any fun w => toks.head? == some (.word w) then
      throw s!"Unexpected text after {quote (render (toks.take 1))}."
    let some (keys, rest) := readKeys toks.length toks | leaveOpen env d toks
    let go (fact : Fact) (remark : String) (rest : List Tok) : Except String Ruling :=
      next (d.and (written toks rest ++ remark) fact) rest
    match rest with
    | .word "set" :: value =>
      if keys.any (· matches .address .. | .port ..) then
        throw "The rule changes addresses or ports, which is not supported."
      assignment d value next
    | .word "vmap" :: value =>
      let (elements, _, rest) ← env.values keys value
      unless rest.isEmpty do throw s!"Unexpected text {quote (render rest)} behind the map."
      let some elements := elements
        | return [(d.and (render toks) (← env.judgeAll keys false none), .open)]
      let other (e : Element) : Bool := e.parts == [[.word "*"]]
      let named := elements.filter (!other ·)
      elements.mapM fun e => do
        let some verdict := verdictOf e.verdict
          | throw s!"Unknown verdict {quote (render e.verdict)}."
        let fact ← if !other e then env.judgeAll keys false (some [e])
          else if named.isEmpty then env.judgeAll keys false none
          else env.judgeAll keys true (some named)
        let text := written toks value ++ " { " ++ ". ".intercalate (e.parts.map render) ++ " }"
        return (d.and text fact, verdict)
    | t :: value =>
      let isSet := t == .sym '{' || (match t with | .word w => w.startsWith "@" | _ => false)
      if keys == [.flags] && !isSet then
        let some (holds, rest) := readFlagTest rest | return ← leaveOpen env d toks
        return ← go (env.answer .flags .state false holds) "" rest
      if isOperator t then
        let compares (t : Tok) : Bool := ["==", "!=", "<", ">", "<=", ">="].any (t == .word ·)
        let behind := value.dropWhile (!compares ·)
        if behind.isEmpty then return ← leaveOpen env d toks
        let (_, _, rest) ← env.values [.other] (behind.drop 1)
        return ← go (← env.judgeAll keys false none) "" rest
      match t with
      | .word op =>
        if ["<", ">", "<=", ">="].contains op then
          let (elements, _, rest) ← env.values keys value
          let range := match keys, elements with
            | [.port ..], some [{ parts := [[.word n]], .. }] => (parseDecimal 5 n).map (compared op)
            | _, _ => none
          let fact ← match range with
            | some i =>
              if i.lo ≤ i.hi && i.hi ≤ maxPort then
                env.judgeAll keys false (some [{ parts := [[.word s!"{i.lo}-{i.hi}"]] }])
              else pure (.cases [])
            | none => env.judgeAll keys false none
          return ← go fact "" rest
        let negated := op == "!=" || op == "!"
        let value := if negated || op == "==" then value else rest
        let (elements, remark, after) ← env.values keys value
        -- Several states cannot be equal to the only one that a connection has.
        if op == "!=" && keys == [.state] && value.head? != some (.sym '{') &&
            (elements.map (·.length)).getD 0 > 1 then
          return ← go (.cases [(env.all, false)]) "" after
        go (← env.judgeAll keys negated elements) remark after
      | _ =>
        let (elements, remark, rest) ← env.values keys rest
        go (← env.judgeAll keys false elements) remark rest
    | [] => throw "A value is missing."

end ConfigGuard.Nftables
