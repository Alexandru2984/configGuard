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

private def policy (rules : List Rule) (invariants : List Invariant := [])
    (families : Families := .ipv4) : Policy :=
  { name := "limits", description := "", families, defaultAction := .deny, zones := [], rules, invariants
    queries := [] }

/-- Overlapping boxes shifted in every dimension, which fragments what is left of the space. -/
private def fragmenting (n : Nat) : List Rule := (List.range n).map fun i =>
  let shifted (step width : Nat) : List Interval := [⟨i * step, i * step + width⟩]
  tcp i (if i % 2 = 0 then .deny else .allow) (shifted 1000 700000) (shifted 7000 900000)
    (shifted 7 30000)

/-- Rules that together cover less than the last one, one address at a time. -/
private def staircase (n : Nat) : List Rule := (List.range n).map fun i =>
  tcp i .allow [.single (2 * i)] [Family.ipv4.addresses] [⟨0, maxPort⟩]

/-- The same rules with other addresses. -/
private def movedBy (offset : Nat) (rules : List Rule) : List Rule := rules.map fun r =>
  let moved (is : List Interval) : List Interval := is.map fun i => ⟨i.lo + offset, i.hi + offset⟩
  { r with matcher := { r.matcher with
      source := moved r.matcher.source, destination := moved r.matcher.destination } }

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

/-- Calls that double at every level, with as many ports and partial returns as a rule can have. -/
private def doubling (levels : Nat) : String :=
  let ports (from' : Nat) : String :=
    ",".intercalate ((List.range 7).map fun j => s!"{from' + 20 * j}:{from' + 20 * j + 9}")
  let chains := (List.range levels).flatMap fun i => [
    s!"-A c{i} -s {i + 1}.0.0.0/9 -d {i + 1}.0.0.0/9 -p tcp -m multiport --dports {ports i} -j RETURN",
    s!"-A c{i} ! -s {i + 1}.0.0.0/10 -p tcp -m multiport ! --sports {ports (3 * i)} -j c{i + 1}",
    s!"-A c{i} -p tcp -m multiport ! --dports {ports (5 * i)} -j c{i + 1}"]
  "\n".intercalate (["*filter", ":INPUT DROP"] ++ (List.range (levels + 1)).map (s!":c{·} -") ++
    ["-A INPUT -j c0"] ++ chains ++ [s!"-A c{levels} -p tcp -m tcp --dport 5000 -j ACCEPT", "COMMIT"])

private def measureImport (name text : String) (maxMs : Nat) : TestM Unit := do
  let start ← IO.monoMsNow
  let result := match Iptables.read text with
    | .ok i => s!"{i.policy.rules.length} rules"
    | .error issues => issues[0]!.message
  IO.println s!"  {name}: {result}"
  let elapsed := (← IO.monoMsNow) - start
  IO.println s!"  {name}: {elapsed} ms"
  check s!"{name} within {maxMs} ms" (elapsed ≤ maxMs) s!"{elapsed} ms"

private def isolated (fs : Families) : Invariant := {
  id := "isolated", description := "", matcher := .everything fs, expect := .deny, severity := .high }

/-- Addresses of IPv6 do not fit in a machine word, which makes the same work slower. -/
def limitsIPv6 : TestM Unit := do
  let far := firstIPv6 + 0x20010db8 * 2 ^ 96
  measure "fragmenting, IPv6" (policy (movedBy far (fragmenting 1000))
    [isolated .ipv6] .ipv6) none 20000
  measure "grid, both families" (policy (grid 8 ++ movedBy far (grid 8))
    [isolated .both] .both) none 20000

def limits : TestM Unit := do
  measure "1000 disjoint rules" (policy (staircase 1000)) (some true) 20000
  measure "1000 identical rules" (policy ((List.range 1000).map fun i =>
    tcp i .allow [⟨0, 9⟩] [⟨0, 9⟩] [⟨0, 9⟩])) none 20000
  measure "fragmenting" (policy (fragmenting 1000) [isolated .ipv4]) none 20000
  measure "grid" (policy (grid 16) [isolated .ipv4]) none 20000
  let p := { policy (fragmenting 1000) [isolated .ipv4] with defaultAction := .allow }
  let r := analyze p
  check "exhausted default coverage is inconclusive"
    (r.inconclusive.contains "default action coverage")
  check "exhausted default coverage is not a confirmed finding"
    (!r.findings.any (·.code == "default_allow"))
  let suite := Suite.run { policy := p, checks := [] }
  check "an exhausted suite cannot pass" (!suite.complete && !suite.passed)
  for levels in [6, 8, 9, 10, 15] do measureImport s!"doubling {levels}" (doubling levels) 20000
  measureImport "returns" ("\n".intercalate (["*filter", ":INPUT DROP", ":r -", "-A INPUT -j r"] ++
    (List.range 2500).map (fun i =>
      s!"-A r -s {i % 200 + 1}.{i % 256}.0.0/16 -d {i / 256}.{i % 256}.0.0/16 -j RETURN") ++
    ["-A r -j ACCEPT"])) 20000

end Tests
