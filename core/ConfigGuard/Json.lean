/-!
# Strict JSON

Configuration files need a stricter reader than general JSON libraries offer:

* duplicate keys are errors, because readers disagree on which value wins;
* nesting and object size are limited while parsing, so hostile input cannot exhaust the stack or
  make the search for duplicates expensive;
* numbers are integers of at most 15 digits, so no input can expand into a huge number.

The parser is covered by tests, not by proofs.
-/

namespace ConfigGuard

inductive Json
  | null
  | bool (b : Bool)
  | num (n : Int)
  | str (s : String)
  | arr (items : Array Json)
  | obj (fields : Array (String × Json))
deriving Repr, BEq, Inhabited

namespace Json

structure SyntaxError where
  code : String
  message : String
  /-- Byte offset in the input. -/
  offset : Nat
deriving Repr, Inhabited

/-- Deepest accepted nesting of arrays and objects. -/
def maxDepth : Nat := 16

/-- Most keys accepted in one object. Keeps the search for duplicate keys cheap. -/
def maxKeys : Nat := 64

/-- Most digits accepted in a number. -/
def maxDigits : Nat := 15

private abbrev Parser := ReaderT ByteArray (StateT Nat (Except SyntaxError))

private def fail {α : Type} (code message : String) : Parser α := do
  throw { code, message, offset := ← get }

private def peek : Parser (Option UInt8) := do
  let input ← read
  let i ← get
  return input[i]?

private def advance : Parser Unit := modify (· + 1)

private def isSpace (c : UInt8) : Bool := c == 0x20 || c == 0x0a || c == 0x0d || c == 0x09

private def isDigit (c : UInt8) : Bool := 0x30 ≤ c && c ≤ 0x39

private partial def skipSpace : Parser Unit := do
  if let some c ← peek then
    if isSpace c then
      advance
      skipSpace

private def unexpected {α : Type} (wanted : String) : Parser α := do
  match ← peek with
  | none => fail "unexpected_end" s!"The document ends where {wanted} was expected."
  | some _ => fail "unexpected_character" s!"Expected {wanted}."

private def expect (c : Char) : Parser Unit := do
  if (← peek) == some c.toUInt8 then advance else unexpected s!"'{c}'"

private def literal (word : String) (value : Json) : Parser Json := do
  for c in word.toList do
    if (← peek) == some c.toUInt8 then advance else unexpected s!"the literal '{word}'"
  return value

private def hexDigit : Parser Nat := do
  let some c ← peek | unexpected "a hexadecimal digit"
  let n := c.toNat
  let value? :=
    if isDigit c then some (n - 0x30)
    else if 0x41 ≤ n && n ≤ 0x46 then some (n - 0x41 + 10)
    else if 0x61 ≤ n && n ≤ 0x66 then some (n - 0x61 + 10)
    else none
  let some value := value? | unexpected "a hexadecimal digit"
  advance
  return value

private def hex4 : Parser Nat := do
  let mut n := 0
  for _ in [0:4] do
    n := n * 16 + (← hexDigit)
  return n

private def unicodeEscape : Parser Char := do
  let hi ← hex4
  if 0xd800 ≤ hi && hi < 0xdc00 then
    expect '\\'
    expect 'u'
    let lo ← hex4
    if 0xdc00 ≤ lo && lo < 0xe000 then
      return Char.ofNat (0x10000 + (hi - 0xd800) * 0x400 + (lo - 0xdc00))
    fail "invalid_escape" "A high surrogate must be followed by a low surrogate."
  if 0xdc00 ≤ hi && hi < 0xe000 then
    fail "invalid_escape" "A low surrogate must follow a high surrogate."
  return Char.ofNat hi

private def escape : Parser Char := do
  let some c ← peek | unexpected "an escape sequence"
  advance
  match Char.ofNat c.toNat with
  | '"' => return '"'
  | '\\' => return '\\'
  | '/' => return '/'
  | 'b' => return Char.ofNat 8
  | 'f' => return Char.ofNat 12
  | 'n' => return '\n'
  | 'r' => return '\r'
  | 't' => return '\t'
  | 'u' => unicodeEscape
  | _ => fail "invalid_escape" "Unknown escape sequence."

/-- The rest of a string, after its opening quote. -/
private partial def stringBody (acc : ByteArray) : Parser String := do
  let some c ← peek | unexpected "the closing quote of a string"
  if c == 0x22 then
    advance
    let some s := String.fromUTF8? acc | fail "invalid_utf8" "A string is not valid UTF-8."
    return s
  else if c == 0x5c then
    advance
    let e ← escape
    stringBody (acc ++ e.toString.toUTF8)
  else if c < 0x20 then
    fail "invalid_string" "Control characters must be escaped in strings."
  else
    advance
    stringBody (acc.push c)

private def string : Parser String := do
  expect '"'
  stringBody .empty

private partial def digits (count n : Nat) : Parser (Nat × Nat) := do
  match ← peek with
  | some c =>
    if isDigit c then
      if count == maxDigits then
        fail "unsupported_number" s!"Numbers have at most {maxDigits} digits."
      advance
      digits (count + 1) (n * 10 + (c.toNat - 0x30))
    else return (count, n)
  | none => return (count, n)

private def number : Parser Json := do
  let start ← get
  let negative := (← peek) == some '-'.toUInt8
  if negative then advance
  let zero := (← peek) == some '0'.toUInt8
  let (count, n) ← digits 0 0
  if count == 0 then unexpected "a digit"
  if zero && count > 1 then
    throw { code := "unsupported_number", message := "Numbers have no leading zeros.", offset := start }
  if let some c ← peek then
    if c == '.'.toUInt8 || c == 'e'.toUInt8 || c == 'E'.toUInt8 then
      fail "unsupported_number" "Only integers are supported."
  return .num (if negative then -(n : Int) else n)

mutual

private partial def value (depth : Nat) : Parser Json := do
  skipSpace
  let some c ← peek | unexpected "a value"
  let result ← match Char.ofNat c.toNat with
    | '{' =>
      if depth == 0 then tooDeep
      advance; skipSpace
      if (← peek) == some '}'.toUInt8 then advance; pure (.obj #[]) else members (depth - 1) #[]
    | '[' =>
      if depth == 0 then tooDeep
      advance; skipSpace
      if (← peek) == some ']'.toUInt8 then advance; pure (.arr #[]) else elements (depth - 1) #[]
    | '"' => .str <$> string
    | 't' => literal "true" (.bool true)
    | 'f' => literal "false" (.bool false)
    | 'n' => literal "null" .null
    | _ => if isDigit c || c == '-'.toUInt8 then number else unexpected "a value"
  skipSpace
  return result
where
  tooDeep {α : Type} : Parser α :=
    fail "nesting_too_deep" s!"Arrays and objects are nested more than {maxDepth} levels deep."

private partial def members (depth : Nat) (acc : Array (String × Json)) : Parser Json := do
  skipSpace
  let start ← get
  if acc.size == maxKeys then
    fail "too_many_keys" s!"An object has more than {maxKeys} keys."
  let key ← string
  if acc.any (·.1 == key) then
    throw { code := "duplicate_key", message := "An object has the same key twice.", offset := start }
  skipSpace
  expect ':'
  let acc := acc.push (key, ← value depth)
  if (← peek) == some ','.toUInt8 then advance; members depth acc
  else
    expect '}'
    return .obj acc

private partial def elements (depth : Nat) (acc : Array Json) : Parser Json := do
  let acc := acc.push (← value depth)
  if (← peek) == some ','.toUInt8 then advance; elements depth acc
  else
    expect ']'
    return .arr acc

end

/-- Parses a complete document. -/
def parse (input : ByteArray) : Except SyntaxError Json := do
  let document : Parser Json := do
    let v ← value maxDepth
    if (← peek).isSome then fail "trailing_characters" "The document continues after its value."
    return v
  (·.1) <$> (document.run input).run 0

/-- One-based line and column (in bytes) of an offset. -/
def position (input : ByteArray) (offset : Nat) : Nat × Nat := Id.run do
  let mut line := 1
  let mut column := 1
  for i in [0:min offset input.size] do
    if input[i]? == some 0x0a then
      line := line + 1
      column := 1
    else
      column := column + 1
  return (line, column)

private def hexChar (n : Nat) : Char := "0123456789abcdef".toList.getD n '0'

private def renderString (s : String) : String :=
  s.foldl (init := "\"") (fun acc c =>
    if c == '"' then acc ++ "\\\""
    else if c == '\\' then acc ++ "\\\\"
    else if c.toNat < 0x20 || c.toNat == 0x7f then
      (acc ++ "\\u00").push (hexChar (c.toNat / 16)) |>.push (hexChar (c.toNat % 16))
    else acc.push c) |>.push '"'

private partial def renderTo (acc : String) : Json → String
  | .null => acc ++ "null"
  | .bool b => acc ++ (if b then "true" else "false")
  | .num n => acc ++ toString n
  | .str s => acc ++ renderString s
  | .arr items => Id.run do
    let mut acc := acc.push '['
    for h : i in [0:items.size] do
      if i > 0 then acc := acc.push ','
      acc := renderTo acc items[i]
    return acc.push ']'
  | .obj fields => Id.run do
    let mut acc := acc.push '{'
    for h : i in [0:fields.size] do
      if i > 0 then acc := acc.push ','
      acc := renderTo ((acc ++ renderString fields[i].1).push ':') fields[i].2
    return acc.push '}'

/-- Compact rendering. -/
def render (j : Json) : String := renderTo "" j

instance : Coe String Json := ⟨.str⟩
instance : Coe Bool Json := ⟨.bool⟩
instance : Coe Nat Json := ⟨fun n => .num n⟩

/-- An array built from a list. -/
def ofList {α : Type} (f : α → Json) (items : List α) : Json := .arr (items.map f).toArray

/-- A field of an object. -/
def field? (j : Json) (key : String) : Option Json :=
  match j with
  | .obj fields => (fields.find? (·.1 == key)).map (·.2)
  | _ => none

end Json

end ConfigGuard
