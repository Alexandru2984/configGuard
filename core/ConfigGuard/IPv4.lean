import ConfigGuard.Interval

/-!
# IPv4 addresses and CIDR prefixes

Addresses are natural numbers below `2 ^ 32`, most significant octet first. The parsers are strict:
octets have no leading zeros (some tools read `010` as octal) and a prefix must not have host bits
set. Parsing itself is covered by tests; the meaning of a parsed prefix is proved.
-/

namespace ConfigGuard.IPv4

/-- Dotted decimal notation. -/
def render (a : Nat) : String :=
  s!"{a / 2 ^ 24 % 256}.{a / 2 ^ 16 % 256}.{a / 2 ^ 8 % 256}.{a % 256}"

/-- A decimal number of at most `maxDigits` digits without a leading zero. -/
def parseDecimal (maxDigits : Nat) (s : String) : Option Nat :=
  let cs := s.toList
  if cs.isEmpty || cs.length > maxDigits || !cs.all Char.isDigit then none
  else if cs.length > 1 && cs.head? == some '0' then none
  else some (cs.foldl (fun n c => n * 10 + (c.toNat - '0'.toNat)) 0)

private def parseOctet (s : String) : Option Nat :=
  (parseDecimal 3 s).filter (· < 256)

/-- Parses strict dotted decimal notation. -/
def parse (s : String) : Option Nat :=
  match (s.splitOn ".").map parseOctet with
  | [some a, some b, some c, some d] => some (a * 2 ^ 24 + b * 2 ^ 16 + c * 2 ^ 8 + d)
  | _ => none

/-- A prefix: the addresses that agree with `addr` on the first `len` bits. -/
structure Cidr where
  addr : Nat
  len : Nat
  len_le : len ≤ 32
deriving Repr, DecidableEq

namespace Cidr

/-- Number of addresses in the block. -/
def blockSize (c : Cidr) : Nat := 2 ^ (32 - c.len)

/-- The first address of the block. -/
def network (c : Cidr) : Nat := c.addr / c.blockSize * c.blockSize

/-- The block as an interval. -/
def toInterval (c : Cidr) : Interval := ⟨c.network, c.network + c.blockSize - 1⟩

/-- `addr/len` with `addr` as written. -/
def render (c : Cidr) : String := s!"{IPv4.render c.addr}/{c.len}"

theorem blockSize_pos (c : Cidr) : 0 < c.blockSize := Nat.two_pow_pos _

/-- An address is in the interval exactly when dropping the host bits gives the same number. -/
theorem mem_toInterval_iff_div (c : Cidr) (a : Nat) :
    a ∈ c.toInterval ↔ a / c.blockSize = c.addr / c.blockSize := by
  have hpos := c.blockSize_pos
  rw [Nat.div_eq_iff hpos, Interval.mem_iff]
  simp only [toInterval, network]

/-- The specification of CIDR matching: agreement on every bit of the prefix. -/
theorem mem_toInterval_iff_bits (c : Cidr) (a : Nat) :
    a ∈ c.toInterval ↔ ∀ i, 32 - c.len ≤ i → a.testBit i = c.addr.testBit i := by
  rw [mem_toInterval_iff_div, blockSize]
  constructor
  · intro h i hi
    have := congrArg (fun n => n.testBit (i - (32 - c.len))) h
    simpa [Nat.testBit_div_two_pow, Nat.sub_add_cancel hi, Nat.add_sub_cancel' hi] using this
  · intro h
    apply Nat.eq_of_testBit_eq
    intro i
    simp only [Nat.testBit_div_two_pow]
    exact h _ (by omega)

end Cidr

end ConfigGuard.IPv4
