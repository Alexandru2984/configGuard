import ConfigGuard.Model

/-!
# Policy documents

What a decoded document contains besides its rules: zones, declared invariants and queries. Zones
are named address sets; they do not change how packets are evaluated.
-/

namespace ConfigGuard

/-- How much the owner trusts the hosts of a zone. Only the risk checks look at it. -/
inductive Trust
  | untrusted
  | restricted
  | trusted
deriving Repr, DecidableEq, Inhabited

inductive Severity
  | info
  | low
  | medium
  | high
  | critical
deriving Repr, DecidableEq, Inhabited

namespace Severity

def name : Severity → String
  | info => "info"
  | low => "low"
  | medium => "medium"
  | high => "high"
  | critical => "critical"

/-- Larger is more severe. -/
def rank : Severity → Nat
  | info => 0
  | low => 1
  | medium => 2
  | high => 3
  | critical => 4

end Severity

structure Zone where
  name : String
  trust : Trust
  addresses : List Interval
deriving Repr, Inhabited

/-- A requirement: every packet that satisfies `matcher` must get the action `expect`. -/
structure Invariant where
  id : String
  description : String
  matcher : Matcher
  expect : Action
  severity : Severity
deriving Repr, Inhabited

/-- A question: which actions do the packets that satisfy `matcher` get? -/
structure Query where
  id : String
  description : String
  matcher : Matcher
deriving Repr, Inhabited

structure Policy where
  name : String
  description : String
  /-- The packets that the policy is about. It says nothing about others. -/
  families : Families := .ipv4
  defaultAction : Action
  zones : List Zone
  /-- In evaluation order. -/
  rules : List Rule
  invariants : List Invariant
  queries : List Query
  /-- Whether the rules also decide traffic that the policy leaves out. -/
  isPartial : Bool := false
deriving Repr, Inhabited

/-- Puts prioritized rules in evaluation order: a smaller number is evaluated earlier. -/
def orderByPriority (rules : List (Nat × Rule)) : List (Nat × Rule) :=
  rules.mergeSort fun a b => decide (a.1 ≤ b.1)

/-- Ordering neither loses, adds nor duplicates rules. -/
theorem orderByPriority_perm (rules : List (Nat × Rule)) :
    (orderByPriority rules).Perm rules :=
  List.mergeSort_perm _ _

/-- After ordering, no rule comes before a rule with a smaller priority number. -/
theorem orderByPriority_sorted (rules : List (Nat × Rule)) :
    (orderByPriority rules).Pairwise fun a b => a.1 ≤ b.1 := by
  have := List.pairwise_mergeSort (le := fun a b : Nat × Rule => decide (a.1 ≤ b.1))
    (by intro a b c; simp; omega) (by intro a b; simp; omega) rules
  simpa [orderByPriority] using this

end ConfigGuard
