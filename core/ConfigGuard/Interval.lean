/-!
# Closed intervals of natural numbers

Every packet dimension (protocol number, address, port) is a bounded natural number, so all
matching conditions reduce to membership in finite unions of closed intervals.
-/

namespace ConfigGuard

/-- The closed interval `[lo, hi]`. It is empty when `hi < lo`. -/
structure Interval where
  lo : Nat
  hi : Nat
deriving Repr, DecidableEq, Inhabited

namespace Interval

instance : Membership Nat Interval := ⟨fun i x => i.lo ≤ x ∧ x ≤ i.hi⟩

theorem mem_iff {x : Nat} {i : Interval} : x ∈ i ↔ i.lo ≤ x ∧ x ≤ i.hi := Iff.rfl

instance (x : Nat) (i : Interval) : Decidable (x ∈ i) :=
  inferInstanceAs (Decidable (i.lo ≤ x ∧ x ≤ i.hi))

/-- The interval holding exactly one value. -/
def single (x : Nat) : Interval := ⟨x, x⟩

/-- Intersection; empty (`hi < lo`) when the operands are disjoint. -/
def inter (a b : Interval) : Interval := ⟨max a.lo b.lo, min a.hi b.hi⟩

theorem mem_inter {x : Nat} {a b : Interval} : x ∈ a.inter b ↔ x ∈ a ∧ x ∈ b := by
  simp only [mem_iff, inter]
  omega

/-- Whether the interval holds at least one value. -/
def nonempty (i : Interval) : Bool := i.lo ≤ i.hi

/--
A value of the interval: a preferred one if possible, otherwise one near the lower bound. The first
value of an address block is skipped because it usually is a network address.
-/
def pick (preferred : List Nat) (i : Interval) : Nat :=
  match preferred.find? fun x => decide (x ∈ i) with
  | some x => x
  | none => if i.lo % 256 = 0 ∧ i.lo < i.hi then i.lo + 1 else i.lo

theorem pick_mem {i : Interval} (h : i.nonempty = true) (preferred : List Nat) :
    i.pick preferred ∈ i := by
  simp only [nonempty, decide_eq_true_eq] at h
  unfold pick
  split
  · rename_i x hx
    simpa using List.find?_some hx
  · rw [mem_iff]; split <;> omega

theorem nonempty_of_mem {x : Nat} {i : Interval} (h : x ∈ i) : i.nonempty = true := by
  simp only [nonempty, decide_eq_true_eq]
  exact Nat.le_trans h.1 h.2

/-- Whether the interval has a value in common with a union. -/
def meets (i : Interval) (is : List Interval) : Bool := is.any fun j => (i.inter j).nonempty

end Interval

/-- Membership in a finite union of intervals. -/
def memUnion (is : List Interval) (x : Nat) : Bool := is.any fun i => decide (x ∈ i)

theorem memUnion_iff {is : List Interval} {x : Nat} :
    memUnion is x = true ↔ ∃ i ∈ is, x ∈ i := by
  simp [memUnion]

end ConfigGuard
