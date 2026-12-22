import ConfigGuard.Interval

/-!
# Addresses and prefixes

All addresses are numbers on one line: first the IPv4 addresses, then the IPv6 addresses. A set of
addresses of both families is therefore an ordinary union of intervals.

The parsers are strict: decimal numbers have no leading zeros (some tools read `010` as octal), and
IPv6 addresses have no zone. Parsing itself is covered by tests; the meaning of a parsed prefix is
proved.
-/

namespace ConfigGuard

/-- A decimal number of at most `maxDigits` digits without a leading zero. -/
def parseDecimal (maxDigits : Nat) (s : String) : Option Nat :=
  let cs := s.toList
  if cs.isEmpty || cs.length > maxDigits || !cs.all Char.isDigit then none
  else if cs.length > 1 && cs.head? == some '0' then none
  else some (cs.foldl (fun n c => n * 10 + (c.toNat - '0'.toNat)) 0)

namespace IPv4

/-- Dotted decimal notation. -/
def render (a : Nat) : String :=
  s!"{a / 2 ^ 24 % 256}.{a / 2 ^ 16 % 256}.{a / 2 ^ 8 % 256}.{a % 256}"

private def parseOctet (s : String) : Option Nat :=
  (parseDecimal 3 s).filter (· < 256)

/-- Parses strict dotted decimal notation. -/
def parse (s : String) : Option Nat :=
  match (s.splitOn ".").map parseOctet with
  | [some a, some b, some c, some d] => some (a * 2 ^ 24 + b * 2 ^ 16 + c * 2 ^ 8 + d)
  | _ => none

end IPv4

namespace IPv6

/-- The recommended notation (RFC 5952): lower case, with `::` for the longest run of zeros. -/
def render (a : Nat) : String :=
  let groups := (List.range 8).map fun i => a / 2 ^ (16 * (7 - i)) % 65536
  let zeros (i : Nat) : Nat := ((groups.drop i).takeWhile (· == 0)).length
  let longest := (List.range 8).foldl (fun best i => if zeros i > zeros best then i else best) 0
  let text (gs : List Nat) : String :=
    ":".intercalate (gs.map fun g => String.ofList (Nat.toDigits 16 g))
  if zeros longest < 2 then text groups
  else s!"{text (groups.take longest)}::{text (groups.drop (longest + zeros longest))}"

private def hexDigit (c : Char) : Option Nat :=
  if c.isDigit then some (c.toNat - '0'.toNat)
  else if 'a' ≤ c && c ≤ 'f' then some (c.toNat - 'a'.toNat + 10)
  else if 'A' ≤ c && c ≤ 'F' then some (c.toNat - 'A'.toNat + 10)
  else none

private def parseGroup (s : String) : Option Nat := do
  guard (0 < s.length && s.length ≤ 4)
  let digits ← s.toList.mapM hexDigit
  return digits.foldl (fun n d => n * 16 + d) 0

/-- Groups separated by colons. At the end of an address, the last two may be written as IPv4. -/
private def parseGroups (atEnd : Bool) (s : String) : Option (List Nat) := do
  if s.isEmpty then return []
  let parts := s.splitOn ":"
  let last := parts.getLastD ""
  let ending ← if atEnd && last.contains '.' then do
      let a ← IPv4.parse last
      pure [a / 65536, a % 65536]
    else pure [← parseGroup last]
  return (← parts.dropLast.mapM parseGroup) ++ ending

/-- Parses an address, in which `::` stands for one or more groups of zeros. -/
def parse (s : String) : Option Nat := do
  let groups ← match s.splitOn "::" with
    | [all] => parseGroups true all
    | [before, after] => do
      let before ← parseGroups false before
      let after ← parseGroups true after
      guard (before.length + after.length < 8)
      pure (before ++ List.replicate (8 - before.length - after.length) 0 ++ after)
    | _ => none
  guard (groups.length = 8)
  return groups.foldl (fun n g => n * 65536 + g) 0

end IPv6

/-- The versions of the Internet Protocol. -/
inductive Family
  | ipv4
  | ipv6
deriving Repr, DecidableEq, Inhabited

/-- The place of the first IPv6 address, after all IPv4 addresses. -/
def firstIPv6 : Nat := 4294967296

/-- The place of the last IPv6 address. -/
def maxAddress : Nat := 340282366920938463463374607436063178751

namespace Family

def name : Family → String
  | ipv4 => "IPv4"
  | ipv6 => "IPv6"

/-- The name in documents. -/
def key : Family → String
  | ipv4 => "ipv4"
  | ipv6 => "ipv6"

/-- Length of an address. -/
def bits : Family → Nat
  | ipv4 => 32
  | ipv6 => 128

/-- The place of the address zero. -/
def first : Family → Nat
  | ipv4 => 0
  | ipv6 => firstIPv6

/-- All addresses of the family. -/
def addresses : Family → Interval
  | ipv4 => ⟨0, firstIPv6 - 1⟩
  | ipv6 => ⟨firstIPv6, maxAddress⟩

/-- A family has `2 ^ bits` addresses in a row. -/
theorem mem_addresses {f : Family} {x : Nat} :
    x ∈ f.addresses ↔ ∃ a, a < 2 ^ f.bits ∧ x = f.first + a := by
  constructor
  · intro h
    refine ⟨x - f.first, ?_⟩
    cases f <;> simp only [Interval.mem_iff, addresses, first, bits, firstIPv6, maxAddress] at h ⊢ <;>
      omega
  · rintro ⟨a, ha, rfl⟩
    cases f <;> simp only [Interval.mem_iff, addresses, first, bits, firstIPv6, maxAddress] at ha ⊢ <;>
      omega

end Family

namespace Address

/-- The family of the address at a place. -/
def family (a : Nat) : Family := if a < firstIPv6 then .ipv4 else .ipv6

def render (a : Nat) : String :=
  if a < firstIPv6 then IPv4.render a else IPv6.render (a - firstIPv6)

/-- The place of an address of either family. -/
def parse (s : String) : Option Nat :=
  if s.contains ':' then (IPv6.parse s).map (firstIPv6 + ·) else IPv4.parse s

/-- Reads `a-b`, two addresses of one family in any order. -/
def parseRange (s : String) : Option (Nat × Nat) := do
  let [a, b] := s.splitOn "-" | none
  let a ← parse a
  let b ← parse b
  guard (family a = family b)
  return (a, b)

end Address

/-- A prefix: the addresses of a family that agree with `addr` on the first `len` bits. -/
structure Prefix where
  family : Family
  /-- The address as a number, not its place. -/
  addr : Nat
  len : Nat
  len_le : len ≤ family.bits
deriving Repr, DecidableEq

namespace Prefix

/-- Number of addresses in the block. -/
def blockSize (c : Prefix) : Nat := 2 ^ (c.family.bits - c.len)

/-- The first address of the block. -/
def network (c : Prefix) : Nat := c.addr / c.blockSize * c.blockSize

/-- The block as an interval of places. -/
def toInterval (c : Prefix) : Interval :=
  ⟨c.family.first + c.network, c.family.first + (c.network + c.blockSize - 1)⟩

/-- Reads an address or a prefix. Host bits may be set. -/
def parse (s : String) : Option Prefix := do
  let (a, len?) ← match s.splitOn "/" with
    | [a] => some (a, none)
    | [a, len] => some (a, some len)
    | _ => none
  let place ← Address.parse a
  let family := Address.family place
  let len ← match len? with
    | none => some family.bits
    | some len => parseDecimal 3 len
  if h : len ≤ family.bits then some ⟨family, place - family.first, len, h⟩ else none

theorem blockSize_pos (c : Prefix) : 0 < c.blockSize := Nat.two_pow_pos _

/-- An address is in the interval exactly when dropping the host bits gives the same number. -/
theorem mem_toInterval_iff_div (c : Prefix) (a : Nat) :
    c.family.first + a ∈ c.toInterval ↔ a / c.blockSize = c.addr / c.blockSize := by
  have hpos := c.blockSize_pos
  rw [Nat.div_eq_iff hpos, Interval.mem_iff]
  simp only [toInterval, network]
  omega

/-- The specification of prefix matching: agreement on every bit of the prefix. -/
theorem mem_toInterval_iff_bits (c : Prefix) (a : Nat) :
    c.family.first + a ∈ c.toInterval ↔
      ∀ i, c.family.bits - c.len ≤ i → a.testBit i = c.addr.testBit i := by
  rw [mem_toInterval_iff_div, blockSize]
  constructor
  · intro h i hi
    have := congrArg (fun n => n.testBit (i - (c.family.bits - c.len))) h
    simpa [Nat.testBit_div_two_pow, Nat.sub_add_cancel hi, Nat.add_sub_cancel' hi] using this
  · intro h
    apply Nat.eq_of_testBit_eq
    intro i
    simp only [Nat.testBit_div_two_pow]
    exact h _ (by omega)

/-- A prefix never reaches into the other family. -/
theorem mem_family (c : Prefix) (h : c.addr < 2 ^ c.family.bits) {x : Nat}
    (hx : x ∈ c.toInterval) : x ∈ c.family.addresses := by
  have hle : c.family.first ≤ x := Nat.le_trans (Nat.le_add_right _ _) hx.1
  obtain ⟨a, rfl⟩ := Nat.exists_eq_add_of_le hle
  refine Family.mem_addresses.mpr ⟨a, ?_, rfl⟩
  have hd := (c.mem_toInterval_iff_div a).mp hx
  have hs : 2 ^ c.family.bits = 2 ^ c.len * c.blockSize := by
    rw [blockSize, ← Nat.pow_add, Nat.add_sub_cancel' c.len_le]
  rw [hs, ← Nat.div_lt_iff_lt_mul c.blockSize_pos] at h ⊢
  rwa [hd]

end Prefix

end ConfigGuard
