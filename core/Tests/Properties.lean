import Tests.Harness

/-!
Random policies, compared with exhaustive evaluation.

Inside a cell bounded by the interval ends of all conditions, every packet behaves the same. The
lower corner of each cell therefore represents all of its packets, and trying every corner is a
complete check that shares no code with the symbolic search.
-/

namespace Tests
open ConfigGuard

abbrev Gen := StateM StdGen

def pick (n : Nat) : Gen Nat := modifyGet fun g => randNat g 0 (n - 1)

def choose {α : Type} [Inhabited α] (xs : List α) : Gen α :=
  return xs.getD (← pick xs.length) default

private def someOf {α : Type} (most : Nat) (g : Gen α) : Gen (List α) := do
  (List.range ((← pick most) + 1)).mapM fun _ => g

private def intervalIn (values : List Nat) : Gen Interval := do
  let a ← choose values
  let b ← choose values
  return ⟨min a b, max a b⟩

def randomFamilies : Gen Families := choose [.ipv4, .ipv6, .both]

/-- Addresses next to the ends of the families. For both of them, an interval can span the border. -/
private def someAddresses : Families → List Nat
  | .ipv4 => [0, 1, 2, 3, 4294967294, 4294967295]
  | .ipv6 => [0, 1, 2, 3].map (firstIPv6 + ·) ++ [maxAddress - 1, maxAddress]
  | .both => [0, 1, 4294967295, firstIPv6, firstIPv6 + 1, maxAddress]

def randomMatcher (fs : Families) : Gen Matcher := do
  let addresses := someAddresses fs
  let ports := [0, 1, 2, 65535]
  let ported := (← pick 3) != 0
  let protocols ← if ported then someOf 2 (choose [⟨6, 6⟩, ⟨17, 17⟩])
    else someOf 2 (choose [⟨0, 255⟩, ⟨1, 1⟩, ⟨6, 6⟩])
  let portList := if ported then someOf 2 (intervalIn ports) else pure [⟨0, 65535⟩]
  return {
    protocols, source := ← someOf 2 (intervalIn addresses)
    destination := ← someOf 2 (intervalIn addresses)
    sourcePorts := ← portList, destinationPorts := ← portList }

def randomRule (fs : Families) (i : Nat) : Gen Rule :=
  return { id := s!"r{i}", action := ← choose [.allow, .deny], matcher := ← randomMatcher fs }

private def randomPolicy : Gen (Action × List Rule × Matcher) := do
  let n := (← pick 6) + 1
  let fs ← randomFamilies
  return (← choose [.allow, .deny], ← (List.range n).mapM (randomRule fs), ← randomMatcher fs)

def distinct {α : Type} [BEq α] (xs : List α) : List α := xs.foldl (fun acc x => if acc.contains x then acc else x :: acc) []

/-- One packet of the families for every cell of the given conditions. -/
def cells (fs : Families) (ms : List Matcher) : List Packet :=
  let starts (limit : Nat) (field : Matcher → List Interval) : List Nat :=
    distinct (0 :: ((ms.flatMap field).flatMap fun i => [i.lo, i.hi + 1]).filter (· ≤ limit))
  let protocols := distinct (starts maxProtocol (·.protocols) ++ [6, 7, 17, 18])
  let sources := distinct (firstIPv6 :: starts maxAddress (·.source))
  let destinations := distinct (firstIPv6 :: starts maxAddress (·.destination))
  let pairs := fs.list.flatMap fun f =>
    let own (as : List Nat) : List Nat := as.filter (· ∈ f.addresses)
    (own sources).flatMap fun source => (own destinations).map (source, ·)
  let sourcePorts := starts maxPort (·.sourcePorts)
  let destinationPorts := starts maxPort (·.destinationPorts)
  protocols.flatMap fun protocol =>
    let ported := protocol = 6 ∨ protocol = 17
    pairs.flatMap fun (source, destination) =>
      (if ported then sourcePorts else [0]).flatMap fun sourcePort =>
        (if ported then destinationPorts else [0]).map fun destinationPort =>
          { protocol, source, destination, sourcePort, destinationPort }

/--
Policies with conditional rules, compared with every combination of conditional rules that apply.
-/
def conditionalPolicies (seed count : Nat) : TestM Unit := do
  let mut gen := mkStdGen seed
  let mut kinds : List String := []
  for i in [0:count] do
    let make : Gen (Families × Action × List Rule × Matcher × Action) := do
      let n := (← pick 5) + 1
      let fs ← randomFamilies
      let rules ← (List.range n).mapM fun i => do
        let r := { ← randomRule fs i with conditional := (← pick 3) == 0 }
        return if (← pick 4) == 0 then { r with matcher := .everything fs } else r
      return (fs, ← choose [.allow, .deny], rules, ← randomMatcher fs, ← choose [.allow, .deny])
    let ((families, defaultAction, rules, matcher, expect), next) := make.run gen
    gen := next
    let name := s!"conditional policy {seed}/{i}"
    let report := analyze {
      name, description := "", families, defaultAction, zones := [], rules
      invariants := [{ id := "i", description := "", matcher, expect, severity := .high }]
      queries := [{ id := "q", description := "", matcher }] }
    let combinations := (List.range (2 ^ rules.length)).map fun bits =>
      resolve (fun r => bits.testBit ((r.id.drop 1).toString.toNat?.getD 0)) rules
    let packets := cells families (matcher :: rules.map (·.matcher))
    let possible (a : Action) : Bool := combinations.any fun rs =>
      packets.any fun p => matcher.test p && evaluate defaultAction rs p == a
    check s!"{name} invariant" <| match report.invariants with
      | [(_, .holds)] => !possible expect.opposite
      | [(_, .violated e)] => possible expect.opposite && e.action == expect.opposite &&
          matcher.test e.packet &&
          combinations.any fun rs => evaluate defaultAction rs e.packet == e.action
      | _ => false
    check s!"{name} query" <| match report.queries with
      | [q] => (q.allowed matches .found _) == possible .allow &&
          (q.denied matches .found _) == possible .deny
      | _ => false
    for (r, status) in report.rules do
      let used := combinations.any fun rs => packets.any fun p =>
        (decidingRule rs p).any (·.id == r.id)
      check s!"{name} {r.id}" ((status == .unreachable) == !used)
      if rules.any (·.conditional) then
        kinds := (if used then "used" else "unused") :: kinds
  for kind in ["used", "unused"] do
    check s!"seed {seed} produces '{kind}' rules" ((kinds.filter (· == kind)).length * 10 ≥ count)

def randomPolicies (seed count : Nat) : TestM Unit := do
  let mut gen := mkStdGen seed
  let mut answers : List (String × Nat) := []
  for i in [0:count] do
    let ((dflt, rules, q), next) := randomPolicy.run gen
    gen := next
    let name := s!"policy {seed}/{i}"
    let all := cells .both (q :: rules.map (·.matcher))
    let fuel := 1000000
    let decide' := fun rs p => evaluate dflt rs p
    -- Reachability in both directions.
    for target in [Action.allow, .deny] do
      let expected := all.any fun p => q.test p && decide' rules p == target
      match (findPacket dflt target rules q fuel).2 with
      | .found p =>
        check s!"{name} found" (expected && q.test p && decide' rules p == target)
        answers := ("found", 1) :: answers
      | .absent =>
        check s!"{name} absent" (!expected)
        answers := ("absent", 1) :: answers
      | .exhausted => check s!"{name} finishes" false
    -- Coverage of the query by the rules.
    let uncovered := all.any fun p => q.test p && !rules.any (·.matcher.test p)
    equal s!"{name} coverage" (covered fuel rules q).2 (if uncovered then .no else .yes)
    -- Pruning keeps every decision and leaves nothing that could still be removed.
    let kept := (prune dflt fuel rules).2.kept
    check s!"{name} pruned policy is equivalent" (all.all fun p => decide' rules p == decide' kept p)
    for r in kept do
      let without := kept.filter (·.id != r.id)
      check s!"{name} {r.id} is needed" (all.any fun p => decide' kept p != decide' without p)
    answers := (if kept.length < rules.length then ("pruned", 1) else ("minimal", 1)) :: answers
  -- Guards against a generator that only produces trivial cases.
  for kind in ["found", "absent", "pruned", "minimal"] do
    let n := (answers.filter (·.1 == kind)).length
    check s!"seed {seed} produces '{kind}' cases" (n * 20 ≥ count) s!"only {n} of {count}"

end Tests
