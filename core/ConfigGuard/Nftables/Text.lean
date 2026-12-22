import ConfigGuard.Import

/-!
# Words and tables of nftables

Splits the output of `nft list ruleset` into tables, chains, rules and sets. What the rules mean is
left to `Rule.lean`.
-/

namespace ConfigGuard.Nftables

open Import

/-! ## Words -/

inductive Tok
  | word (s : String)
  /-- Text in double quotes. -/
  | str (s : String)
  /-- One of `{ } ( ) , |`. -/
  | sym (c : Char)
  /-- The end of a line, or a semicolon. -/
  | stop
  /-- A comment behind other text on its line. -/
  | note (s : String)
deriving DecidableEq, Repr, Inhabited

def lex (text : String) : Except Issue (Array (Nat × Tok)) := do
  let mut out := #[]
  let mut n := 1
  let mut word := ""
  let mut quoted : Option String := none
  let mut comment : Option String := none
  let mut blank := true
  let mut joined := false
  -- The added line end finishes the last line.
  for c in text.toList ++ ['\n'] do
    if let some s := quoted then
      if c == '\n' then
        throw (problem n "unterminated_string" "A quoted text does not end on this line.")
      else if c == '"' then
        out := out.push (n, .str s)
        quoted := none
      else quoted := some (s.push c)
      continue
    if let some s := comment then
      if c != '\n' then
        comment := some (s.push c)
        continue
      unless blank do out := out.push (n, .note s.trimAscii.toString)
      comment := none
    if c == '\n' then
      unless word.isEmpty do out := out.push (n, .word word)
      unless joined do out := out.push (n, .stop)
      word := ""
      joined := false
      blank := true
      n := n + 1
      continue
    if joined && !c.isWhitespace then
      throw (problem n "unknown_line" "Only a line end can follow a backslash.")
    if c.isWhitespace || "\"#\\;{}(),|".contains c then
      unless word.isEmpty do out := out.push (n, .word word)
      word := ""
      if c == '"' then quoted := some ""
      else if c == '#' then comment := some ""
      else if c == '\\' then joined := true
      else if c == ';' then out := out.push (n, .stop)
      else unless c.isWhitespace do out := out.push (n, .sym c)
      unless c.isWhitespace || c == '#' do blank := false
    else
      word := word.push c
      blank := false
  return out

/-- Words as `nft` prints them. -/
def render (toks : List Tok) : String := Id.run do
  let mut out := ""
  let mut tight := true
  let mut depth := 0
  for t in toks do
    let s := match t with
      | .word s => s
      | .str s => s!"\"{s}\""
      | .sym c => c.toString
      | .stop | .note _ => ""
    unless tight || t == .sym ',' || t == .sym ')' do out := out.push ' '
    out := out ++ s
    if t == .sym '{' then depth := depth + 1
    if t == .sym '}' then depth := depth - 1
    tight := t == .sym '(' || (t == .sym ',' && depth = 0)
  return out

/-- Removes what a rule has counted so far, which is not a part of it. -/
private def withoutCounts : List Tok → List Tok
  | .word "counter" :: .word "packets" :: _ :: .word "bytes" :: _ :: rest =>
    .word "counter" :: withoutCounts rest
  | .word "last" :: .word "used" :: _ :: rest => .word "last" :: withoutCounts rest
  | t :: rest => t :: withoutCounts rest
  | [] => []

/-! ## Tables -/

/-- An entry of a set or a map. -/
structure Element where
  /-- The values, of which there are several if the set combines fields. -/
  parts : List (List Tok)
  /-- What a map has for it. -/
  verdict : List Tok := []
deriving Inhabited

inductive Content
  | known (elements : List Element)
  /-- The entries change while the rules are in force, are not listed, or are too many. -/
  | varying (remark : String)
deriving Inhabited

structure Line where
  number : Nat
  toks : List Tok
deriving Inhabited

structure Hook where
  kind : String
  name : String
  priority : Int
  policy : Action := .allow
  line : Nat
deriving Inhabited

structure ChainBody where
  /-- Names the chain in the identifiers of its rules. -/
  label : String := ""
  hook : Option Hook := none
  rules : Array Line := #[]
deriving Inhabited

structure Table where
  family : String
  name : String
  /-- The table is not in force. -/
  dormant : Bool := false
  order : Array String := #[]
  chains : Std.HashMap String ChainBody := {}
  sets : Std.HashMap String Content := {}
deriving Inhabited

/-- Most entries of a set that become part of the rules. -/
def maxElements : Nat := 1024

def splitOn (separator : Tok) (toks : List Tok) : List (List Tok) :=
  toks.foldr (init := [[]]) fun t out =>
    if t == separator then [] :: out else match out with
      | part :: rest => (t :: part) :: rest
      | [] => [[t]]

/-- The entries between braces, and whether they are fixed. -/
def readElements (toks : List Tok) : List Element × Bool :=
  let entries := (splitOn (.sym ',') toks).filter (!·.isEmpty)
  let read (entry : List Tok) : Element × Bool :=
    let key := entry.takeWhile (· != .word ":")
    let isAttribute (t : Tok) : Bool := ["timeout", "expires", "counter", "comment", "limit", "quota",
      "ct", "last"].any (t == .word ·)
    let value := key.takeWhile (!isAttribute ·)
    let harmless := (key.drop value.length).all fun t =>
      !(["timeout", "expires", "limit", "quota", "ct"].any (t == .word ·))
    ({ parts := splitOn (.word ".") value, verdict := entry.drop (key.length + 1) }, harmless)
  let all := entries.map read
  (all.map (·.1), all.all (·.2))

private def content (toks : List Tok) (fixed : Bool) : Content :=
  let (elements, harmless) := readElements toks
  -- `nft -t` leaves the entries out, which looks like an empty set.
  if !fixed || !harmless || elements.isEmpty then .varying ""
  else if elements.length > maxElements then
    .varying s!" with {elements.length} entries, #{(render toks).hash}"
  else .known elements

private inductive Level
  | top | table | chain (name : String) | set (name : String) | other
deriving BEq

private def notListing (n : Nat) : Issue :=
  problem n "unknown_line" "This is not part of the output of 'nft list ruleset'. Commands, variables \
    and includes are not read."

private def priorityOf (toks : List Tok) : Option Int :=
  let named : List (String × Int) := [("raw", -300), ("mangle", -150), ("dstnat", -100), ("filter", 0),
    ("security", 50), ("srcnat", 100)]
  match toks with
  | [.word a] => (named.lookup a).or a.toInt?
  | [.word a, .word "+", .word b] => return (← named.lookup a) + (← b.toNat?)
  | [.word a, .word "-", .word b] => return (← named.lookup a) - (← b.toNat?)
  | _ => none

/-- Reads a statement in the braces of a chain. -/
private def chainStatement (n : Nat) (body : ChainBody) (toks : List Tok) :
    Except Issue ChainBody := do
  match toks with
  | .word "type" :: .word kind :: .word "hook" :: .word name :: rest =>
    let some priority := priorityOf ((rest.dropWhile (· != .word "priority")).drop 1)
      | throw (problem n "invalid_hook" "The priority of this chain cannot be read.")
    return { body with hook := some { kind, name, priority, line := n } }
  | [.word "policy", .word policy] =>
    let some hook := body.hook | throw (notListing n)
    match policy with
    | "accept" => return { body with hook := some { hook with policy := .allow } }
    | "drop" => return { body with hook := some { hook with policy := .deny } }
    | _ => throw (problem n "invalid_policy" "The policy of a chain must be accept or drop.")
  | [.word "comment", .str _] => return body
  | .word "device" :: _ | .word "devices" :: _ | .word "flags" :: _ => return body
  | _ => return { body with rules := body.rules.push { number := n, toks := withoutCounts toks } }

/-- Reads a statement in the braces of a set or map. -/
private def setStatement (current : Option Content) (fixed : Bool) (toks : List Tok) :
    Option Content × Bool :=
  match toks with
  | .word "elements" :: .word "=" :: .sym '{' :: rest => (some (content rest.dropLast fixed), fixed)
  | .word w :: _ =>
    let harmless := ["type", "typeof", "size", "policy", "auto-merge", "counter", "comment"].contains w ||
      (w == "flags" && toks.all fun t => t != .word "dynamic" && t != .word "timeout")
    (current, fixed && harmless)
  | _ => (current, false)

def readTables (toks : Array (Nat × Tok)) : Except Issue (Array Table) := do
  let mut done : Array Table := #[]
  let mut taken : Std.HashSet (String × String) := {}
  let mut table : Table := { family := "", name := "" }
  let mut level := Level.top
  let mut body : ChainBody := {}
  let mut set : Option Content × Bool := (none, true)
  let mut statement : Array Tok := #[]
  let mut start := 1
  let mut depth := 0
  for (n, t) in toks do
    if statement.isEmpty then start := n
    if depth = 0 && (t == .stop || t == .sym '}') then
      let words := statement.toList
      statement := #[]
      unless words.isEmpty do
        match level with
        | .top =>
          -- What often comes before the rules in a file. It would undo them behind them.
          let resets := match words with
            | [.word "flush", .word "ruleset"] | [.word "table", _, _] => true
            | [.word command, .word "table", _, _] => ["add", "delete", "destroy", "flush"].contains command
            | _ => false
          unless resets && done.isEmpty do throw (notListing start)
        | .table => match words with
          | .word "flags" :: flags =>
            if flags.contains (.word "dormant") then table := { table with dormant := true }
          | [.word "comment", .str _] => pure ()
          | _ => throw (notListing start)
        | .chain _ => body ← chainStatement start body words
        | .set _ => set := setStatement set.1 set.2 words
        | .other => pure ()
      if t == .sym '}' then
        match level with
        | .top => throw (notListing n)
        | .table =>
          if taken.contains (table.family, table.name) then
            throw (problem n "duplicate_table" s!"The table {quote table.name} appears twice.")
          taken := taken.insert (table.family, table.name)
          done := done.push table
          level := .top
        | .chain name =>
          if table.chains.contains name then
            throw (problem n "duplicate_chain" s!"The chain {quote name} appears twice.")
          table := { table with order := table.order.push name, chains := table.chains.insert name body }
          level := .table
        | .set name =>
          -- Attributes that make a set vary may come after its entries.
          let result := match set with
            | (some content, true) => content
            | _ => .varying ""
          table := { table with sets := table.sets.insert name result }
          level := .table
        | .other => level := .table
      continue
    match t with
    | .stop => pure ()
    | .note s =>
      if depth = 0 && level matches .chain _ && !s.startsWith "handle " then statement := statement.push t
    | .sym '{' =>
      let words := statement.toList
      if depth = 0 && level == .top then
        let (family, name) ← match words with
          | [.word "table", .word name] => pure ("ip", name)
          | [.word "table", .word family, .word name] => pure (family, name)
          | _ => throw (notListing start)
        unless ["ip", "ip6", "inet", "arp", "bridge", "netdev"].contains family do throw (notListing start)
        table := { family, name }
        level := .table
        statement := #[]
      else if depth = 0 && level == .table then
        level := match words with
          | [.word "chain", .word name] => .chain name
          | [.word "set", .word name] | [.word "map", .word name] => .set name
          | _ => .other
        body := {}
        set := (none, true)
        statement := #[]
      else
        depth := depth + 1
        statement := statement.push t
    | .sym '}' =>
      depth := depth - 1
      statement := statement.push t
    | _ => statement := statement.push t
  if level != .top || depth != 0 then
    throw (problem ((toks.back?.map (·.1)).getD 1) "unterminated_block" "A closing brace is missing.")
  unless statement.isEmpty do throw (notListing start)
  return done

end ConfigGuard.Nftables
