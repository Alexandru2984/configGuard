import Tests.Harness

/-! Address, CIDR and JSON edge cases, and evaluation of hand-checked policies. -/

namespace Tests
open ConfigGuard

def addresses : TestM Unit := do
  let valid := [("0.0.0.0", 0), ("255.255.255.255", 4294967295), ("10.0.0.1", 167772161),
    ("192.168.1.255", 3232236031), ("1.2.3.4", 16909060)]
  for (s, n) in valid do
    equal s!"parse {s}" (IPv4.parse s) (some n)
    equal s!"render {s}" (IPv4.render n) s
  for s in ["", "1", "1.2.3", "1.2.3.4.5", "256.0.0.1", "1.2.3.-4", "01.2.3.4", "1.2.3.04",
      "1..2.3", " 1.2.3.4", "1.2.3.4 ", "0x7f.0.0.1", "1.2.3.a", "1.2.3.٤", "1000.0.0.1"] do
    equal s!"reject '{s}'" (IPv4.parse s) none

def prefixes : TestM Unit := do
  let block (addr len : Nat) (h : len ≤ 32 := by decide) := (⟨addr, len, h⟩ : IPv4.Cidr).toInterval
  equal "/0 is everything" (block 0 0) ⟨0, 4294967295⟩
  equal "/0 ignores the address" (block 4294967295 0) ⟨0, 4294967295⟩
  equal "/32 is one address" (block 167772161 32) ⟨167772161, 167772161⟩
  equal "/32 at the top" (block 4294967295 32) ⟨4294967295, 4294967295⟩
  equal "/31 has two addresses" (block 167772160 31) ⟨167772160, 167772161⟩
  equal "/24" (block 167772160 24) ⟨167772160, 167772415⟩
  equal "/1 upper half" (block 2147483648 1) ⟨2147483648, 4294967295⟩
  equal "/8 from a host address" (block 167772161 8) ⟨167772160, 184549375⟩
  -- The interval agrees with the bit-level definition next to every block boundary.
  for l in List.finRange 33 do
    let len := l.val
    let c : IPv4.Cidr := ⟨3232235777, len, by omega⟩
    let i := c.toInterval
    for a in [i.lo - 1, i.lo, i.hi, i.hi + 1] do
      if a ≤ maxAddress then
        check s!"/{len} boundary {a}"
          (decide (a ∈ i) == (a / 2 ^ (32 - len) == c.addr / 2 ^ (32 - len)))

private def parseText (s : String) : Except String Json :=
  match Json.parse s.toUTF8 with
  | .ok j => .ok j
  | .error e => .error e.code

private def nested (n : Nat) : String := "".pushn '[' n ++ "".pushn ']' n

def json : TestM Unit := do
  let good : List (String × Json) := [
    ("null", .null), (" true ", .bool true), ("0", .num 0), ("-12", .num (-12)),
    ("999999999999999", .num 999999999999999), ("\"\"", .str ""),
    ("\"a\\n\\u0041\\\"\\/\"", .str "a\nA\"/"), ("\"\\ud83d\\ude00\"", .str "😀"),
    ("\"é\"", .str "é"), ("[]", .arr #[]), ("{}", .obj #[]),
    ("[1, [2], {}]", .arr #[.num 1, .arr #[.num 2], .obj #[]]),
    ("{\"a\": 1, \"b\": [null]}", .obj #[("a", .num 1), ("b", .arr #[.null])])]
  for (s, j) in good do
    check s!"parse {s}" (match parseText s with | .ok k => k == j | _ => false)
    check s!"round trip {s}" (match parseText j.render with | .ok k => k == j | _ => false)
  let bad := [
    ("", "unexpected_end"), ("[1,", "unexpected_end"), ("[1,]", "unexpected_character"),
    ("{\"a\":1,}", "unexpected_character"), ("{a:1}", "unexpected_character"),
    ("tru", "unexpected_end"), ("nul!", "unexpected_character"), ("'a'", "unexpected_character"),
    ("1 2", "trailing_characters"), ("{} x", "trailing_characters"),
    ("{\"a\":1,\"a\":2}", "duplicate_key"), ("{\"a\":1,\"\\u0061\":2}", "duplicate_key"),
    ("1.5", "unsupported_number"), ("1e9999999999", "unsupported_number"),
    ("01", "unsupported_number"), ("1234567890123456", "unsupported_number"),
    ("-", "unexpected_end"), ("+1", "unexpected_character"), ("NaN", "unexpected_character"),
    ("\"\\x\"", "invalid_escape"), ("\"\\ud800\"", "unexpected_character"),
    ("\"\\ud800\\u0041\"", "invalid_escape"), ("\"\\udc00\"", "invalid_escape"),
    ("\"a\nb\"", "invalid_string"), ("\"abc", "unexpected_end"),
    ("// c\n1", "unexpected_character"),
    (nested 17, "nesting_too_deep"), ("".pushn '[' 200000, "nesting_too_deep")]
  for (s, code) in bad do
    check s!"reject {s.take 30}" (match parseText s with | .error c => c == code | _ => false)
      s!"expected {code}, got {match parseText s with | .error c => c | .ok _ => "a value"}"
  check "nesting at the limit" (parseText (nested 16)).toBool
  let keys (n : Nat) := "{" ++ ",".intercalate ((List.range n).map fun i => s!"\"k{i}\":0") ++ "}"
  check "keys at the limit" (parseText (keys 64)).toBool
  check "too many keys" (parseText (keys 65) matches .error "too_many_keys")
  -- Long inputs must not exhaust the stack.
  let wide := 130000
  check "long array" ((parseText ("[" ++ String.join (List.replicate wide "1,") ++ "1]")).toBool)
  check "long string" ((parseText ("\"" ++ "".pushn 'x' (2 * wide) ++ "\"")).toBool)
  check "long blank" ((parseText ("".pushn ' ' (2 * wide) ++ "1")).toBool)
  check "long number" (parseText ("".pushn '1' wide) matches .error "unsupported_number")
  check "many escapes" ((parseText ("\"" ++ String.join (List.replicate (wide / 3) "\\u0041") ++ "\"")).toBool)
  check "invalid UTF-8" (Json.parse ⟨#[0x22, 0xff, 0x22]⟩ matches .error { code := "invalid_utf8", .. })
  equal "position" (Json.position "{\n  x".toUTF8 4) (2, 3)

/-- The cases of `fixtures/evaluation`: packets with hand-computed decisions. -/
def evaluation (dir : System.FilePath) : TestM Unit := do
  let str (j : Json) (key : String) : String := match j.field? key with | some (.str s) => s | _ => ""
  let nat (j : Json) (key : String) : Nat := match j.field? key with | some (.num n) => n.toNat | _ => 0
  for entry in ← (dir / "evaluation").readDir do
    let .ok j := Json.parse (← IO.FS.readBinFile entry.path) | check s!"{entry.path}" false; continue
    let some policy := j.field? "policy" | check s!"{entry.path}" false "no policy"; continue
    match decodePolicy policy with
    | .error issues => check s!"{entry.path}" false (repr issues |>.pretty)
    | .ok p =>
      let some (.arr cases) := j.field? "cases" | check s!"{entry.path}" false "no cases"; continue
      check s!"{entry.fileName} has cases" (cases.size > 0)
      for c in cases do
        let packet : Packet := {
          protocol := nat c "protocol", source := (IPv4.parse (str c "source")).getD 0
          destination := (IPv4.parse (str c "destination")).getD 0
          sourcePort := nat c "sourcePort", destinationPort := nat c "destinationPort" }
        let name := s!"{entry.fileName}: {str c "name"}"
        equal name (evaluate p.defaultAction p.rules packet).name (str c "action")
        equal s!"{name} (rule)" ((decidingRule p.rules packet).map (·.id))
          (match c.field? "rule" with | some (.str s) => some s | _ => none)

end Tests
