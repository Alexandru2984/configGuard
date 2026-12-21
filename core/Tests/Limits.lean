import Tests.Harness

/-!
Worst-case policies. Work is bounded by a budget, so these run in bounded time, and an exhausted
budget must show up as an incomplete report instead of as a clean one.
-/

namespace Tests
open ConfigGuard

private def tcp (i : Nat) (action : Action) (source destination ports : List Interval) : Rule :=
  { id := s!"r{i}", action
    matcher := { protocols := [⟨6, 6⟩], source, destination, sourcePorts := ports
                 destinationPorts := ports } }

private def policy (rules : List Rule) (invariants : List Invariant := []) : Policy :=
  { name := "limits", description := "", defaultAction := .deny, zones := [], rules, invariants
    queries := [] }

private def everything : Matcher := {
  protocols := [⟨0, 255⟩], source := [⟨0, maxAddress⟩], destination := [⟨0, maxAddress⟩]
  sourcePorts := [⟨0, maxPort⟩], destinationPorts := [⟨0, maxPort⟩] }

/-- Overlapping boxes shifted in every dimension, which fragments what is left of the space. -/
private def fragmenting (n : Nat) : List Rule := (List.range n).map fun i =>
  let shifted (step width : Nat) : List Interval := [⟨i * step, i * step + width⟩]
  tcp i (if i % 2 = 0 then .deny else .allow) (shifted 1000 700000) (shifted 7000 900000)
    (shifted 7 30000)

/-- Rules that together cover less than the last one, one address at a time. -/
private def staircase (n : Nat) : List Rule := (List.range n).map fun i =>
  tcp i .allow [.single (2 * i)] [⟨0, maxAddress⟩] [⟨0, maxPort⟩]

private def grid (n : Nat) : List Rule := (List.range n).map fun i =>
  let odd (k : Nat) : List Interval := (List.range k).map fun j => .single (2 * (j + i))
  tcp i (if i % 2 = 0 then .deny else .allow) (odd 8) (odd 8) (odd 4)

private def measure (name : String) (p : Policy) (complete : Option Bool) (maxMs : Nat) :
    TestM Unit := do
  let start ← IO.monoMsNow
  let r := analyze p
  -- Printing forces the result before the clock is read again.
  IO.println s!"  {name}: work {r.work}, {r.findings.length} findings, \
    {r.inconclusive.length} inconclusive"
  let elapsed := (← IO.monoMsNow) - start
  IO.println s!"  {name}: {elapsed} ms"
  check s!"{name} within {maxMs} ms" (elapsed ≤ maxMs) s!"{elapsed} ms"
  check s!"{name} stays within the budget" (r.work ≤ workLimit)
  if let some c := complete then equal s!"{name} complete" r.inconclusive.isEmpty c
  for (i, status) in r.invariants do
    if status matches .inconclusive then
      check s!"{name} reports '{i.id}' as open" (r.inconclusive.any (· == s!"invariant '{i.id}'"))

def limits : TestM Unit := do
  let isolated : Invariant := {
    id := "isolated", description := "", matcher := everything, expect := .deny, severity := .high }
  measure "1000 disjoint rules" (policy (staircase 1000)) (some true) 20000
  measure "1000 identical rules" (policy ((List.range 1000).map fun i =>
    tcp i .allow [⟨0, 9⟩] [⟨0, 9⟩] [⟨0, 9⟩])) none 20000
  measure "fragmenting" (policy (fragmenting 1000) [isolated]) none 20000
  measure "grid" (policy (grid 16) [isolated]) none 20000

end Tests
