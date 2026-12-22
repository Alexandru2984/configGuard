import ConfigGuard.Interval
import ConfigGuard.Number

/-!
# Addresses and prefixes

All addresses are numbers on one line: first the IPv4 addresses, then the IPv6 addresses. A set of
addresses of both families is therefore an ordinary union of intervals.

This module has the meaning of prefixes and the readers. The readers are strict: decimal numbers have no
leading zeros, and IPv6 addresses have no zone. `AddressText.lean` proves which texts they accept, and as
what.
-/

namespace ConfigGuard

namespace IPv4

/-- Dotted decimal notation. -/
def render (a : Nat) : String :=
  s!"{a / 2 ^ 24 % 256}.{a / 2 ^ 16 % 256}.{a / 2 ^ 8 % 256}.{a % 256}"

/-- Reads strict dotted decimal notation. -/
def ofChars (cs : List Char) : Option Nat :=
  match (cs.splitOn '.').map (decimalOf 3) with
  | [some a, some b, some c, some d] =>
    if a < 256 ∧ b < 256 ∧ c < 256 ∧ d < 256 then
      some (a * 2 ^ 24 + b * 2 ^ 16 + c * 2 ^ 8 + d) else none
  | _ => none

def parse (s : String) : Option Nat := ofChars s.toList

end IPv4

namespace IPv6

/-- The groups of 16 bits, from the first to the last. -/
def groups (a : Nat) : List Nat := (List.range 8).map fun i => a / 2 ^ (16 * (7 - i)) % 65536

/-- How many zeros a list begins with. -/
def leadingZeros (gs : List Nat) : Nat := (gs.takeWhile (· == 0)).length

/-- The recommended notation (RFC 5952): lower case, with `::` for the longest run of zeros. -/
def render (a : Nat) : String :=
  let zeros (i : Nat) : Nat := leadingZeros ((groups a).drop i)
  let longest := (List.range 8).foldl (fun best i => if zeros i > zeros best then i else best) 0
  if zeros longest < 2 then text (groups a)
  else text ((groups a).take longest) ++ "::" ++ text ((groups a).drop (longest + zeros longest))
where
  text (gs : List Nat) : String :=
    ":".intercalate (gs.map fun g => String.ofList (Nat.toDigits 16 g))

/-- Reads a group of up to four hexadecimal digits. -/
def groupOf (cs : List Char) : Option Nat :=
  if cs.length ≤ 4 then
    match (cs.map Char.toLower).mapM (digitOf 16) with
    | some [] | none => none
    | some digits => some (valueOf 16 digits)
  else none

/-- Reads the texts between colons. The last one of an address may be two groups, written as IPv4. -/
def groupsOf (atEnd : Bool) : List (List Char) → Option (List Nat)
  | [] => none
  | [last] =>
    if atEnd ∧ '.' ∈ last then (IPv4.ofChars last).map fun a => [a / 65536, a % 65536]
    else (groupOf last).map ([·])
  | part :: next :: rest =>
    match groupOf part, groupsOf atEnd (next :: rest) with
    | some g, some gs => some (g :: gs)
    | _, _ => none

/-- Reads what is on one side of `::`, which can be nothing. -/
def sideOf (atEnd : Bool) (cs : List Char) : Option (List Nat) :=
  if cs = [] then some [] else groupsOf atEnd (cs.splitOn ':')

/-- What is before and after the first `::`. -/
def cut : List Char → Option (List Char × List Char)
  | [] => none
  | c :: rest =>
    if c = ':' ∧ rest.head? = some ':' then some ([], rest.drop 1)
    else (cut rest).map fun (before, after) => (c :: before, after)

/-- No notation is longer than this one: `ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255`. -/
def maxLength : Nat := 45

/-- Reads an address, in which `::` stands for one or more groups of zeros. -/
def ofChars (cs : List Char) : Option Nat :=
  if cs.length ≤ maxLength then read cs else none
where
  read (cs : List Char) : Option Nat :=
    match cut cs with
    | none =>
      match groupsOf true (cs.splitOn ':') with
      | some gs => if gs.length = 8 then some (valueOf 65536 gs) else none
      | none => none
    | some (before, after) =>
      match sideOf false before, sideOf true after with
      | some before, some after =>
        if before.length + after.length < 8 then
          some (valueOf 65536 (before ++ List.replicate (8 - before.length - after.length) 0 ++ after))
        else none
      | _, _ => none

def parse (s : String) : Option Nat := ofChars s.toList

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

/-- Reads an address of either family as its place. -/
def ofChars (cs : List Char) : Option Nat :=
  (IPv4.ofChars cs).or ((IPv6.ofChars cs).map (firstIPv6 + ·))

def parse (s : String) : Option Nat := ofChars s.toList

/-- Reads `a-b`, two addresses of one family in any order. -/
def parseRange (s : String) : Option (Nat × Nat) :=
  match (s.toList.splitOn '-').map ofChars with
  | [some a, some b] => if family a = family b then some (a, b) else none
  | _ => none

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

/-- The prefix of this length around the address at a place. -/
def around (place len : Nat) : Option Prefix :=
  if h : len ≤ (Address.family place).bits then
    some ⟨Address.family place, place - (Address.family place).first, len, h⟩ else none

/-- Reads an address or a prefix. Host bits may be set. -/
def parse (s : String) : Option Prefix :=
  match s.toList.splitOn '/' with
  | [address] => (Address.ofChars address).bind fun place => around place (Address.family place).bits
  | [address, len] =>
    match Address.ofChars address, decimalOf 3 len with
    | some place, some len => around place len
    | _, _ => none
  | _ => none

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
