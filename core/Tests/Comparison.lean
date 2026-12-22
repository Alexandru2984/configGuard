import Tests.Iptables
import Tests.Properties

/-!
Comparisons of two versions of a policy. Random versions are compared with an exhaustive evaluation
of one packet per cell under every combination of conditions, and random iptables rules with an
interpreter that follows calls.
-/

namespace Tests
open ConfigGuard

private def version (defaultAction : Action) (rules : List Rule) (families : Families := .ipv4) :
    Policy :=
  { name := "", description := "", families, defaultAction, zones := [], rules, invariants := [], queries := [] }

private def compared (before after : Policy) : Comparison := comparePolicies workLimit before after

/-- Reviewed comparisons of the samples. -/
def goldenComparisons (dir : System.FilePath) (update : Bool) : TestM Unit := do
  let load (path : System.FilePath) : IO (Except (Array Issue) Policy) := do
    if path.extension == some "rules" then
      return (Iptables.read (← IO.FS.readFile path)).map (·.policy)
    else return readPolicy (← IO.FS.readBinFile path)
  for (name, before, after) in [
      ("server", "iptables/server.rules", "comparisons/server-next.rules"),
      ("three-tier", "policies/three-tier.json", "comparisons/three-tier-next.json"),
      ("reordered", "policies/three-tier.json", "comparisons/three-tier-reordered.json")] do
    match ← load (dir / before), ← load (dir / after) with
    | .ok a, .ok b =>
      let expected := dir / "comparisons" / "expected" / s!"{name}.json"
      let actual := (withoutWork (Render.comparison a b (compared a b))).render ++ "\n"
      if update then IO.FS.writeFile expected actual
      check s!"{name} matches {expected}"
        ((← expected.pathExists) && (← IO.FS.readFile expected) == actual)
    | .error issues, _ | _, .error issues => check name false (repr issues |>.pretty)

/-- Rules, a few of them conditional. Some share a condition, and some have no text for it. -/
private def someRules (fs : Families) (n first : Nat) : Gen (List Rule) :=
  (List.range n).mapM fun i => do
    let r ← randomRule fs (first + i)
    let r ← if (← pick 4) == 0 then pure { r with matcher := .everything fs } else pure r
    if (← pick 3) != 0 then return r
    return { r with conditional := true, condition := ← choose ["", "a", "a", "b"] }

/-- Another version of a policy: the same rules with a few edits. -/
private def edited (fs : Families) (rules : List Rule) : Gen (List Rule) := do
  let mut out := rules
  for i in [0:(← pick 3)] do
    let at' ← pick (out.length + 1)
    match ← pick 5 with
    | 0 => out := out.eraseIdx at'
    | 1 => out := out.take at' ++ (← someRules fs 1 (10 + i)) ++ out.drop at'
    | 2 => out := out.drop at' ++ out.take at'
    | 3 =>
      let m ← randomMatcher fs
      out := out.modify at' ({ · with matcher := m })
    | _ => out := out.modify at' fun r => { r with conditional := !r.conditional, condition := "" }
  return out

def randomComparisons (seed count : Nat) : TestM Unit := do
  let mut gen := mkStdGen seed
  let mut kinds : List String := []
  for i in [0:count] do
    let make : Gen (Policy × Policy) := do
      let fs ← randomFamilies
      let dflt ← choose [Action.allow, .deny]
      let rules ← someRules fs ((← pick 4) + 1) 0
      let other ← if (← pick 5) == 0 then choose [Action.allow, .deny] else pure dflt
      return (version dflt rules fs, version other (← edited fs rules) fs)
    let ((before, after), next) := make.run gen
    gen := next
    let name := s!"comparison {seed}/{i}"
    let result := compared before after
    check s!"{name} is complete" result.complete
    let rules := before.rules ++ after.rules
    let keys := distinct ((rules.filter (·.conditional)).map (·.key))
    let worlds := (List.range (2 ^ keys.length)).map fun bits (k : Key) =>
      bits.testBit (keys.idxOf k)
    let resolved := worlds.map fun holds =>
      let applies (r : Rule) : Bool := !r.conditional || holds r.key
      (before.rules.filter applies, after.rules.filter applies)
    let outcome (p : Packet) (rs : List Rule × List Rule) :
        (Action × Option String) × (Action × Option String) :=
      ((evaluate before.defaultAction rs.1 p, (decidingRule rs.1 p).map (·.id)),
        (evaluate after.defaultAction rs.2 p, (decidingRule rs.2 p).map (·.id)))
    let mut expected : List (Option String × Option String) := []
    for p in cells before.families (rules.map (·.matcher)) do
      for rs in resolved do
        let ((a, r), (b, s)) := outcome p rs
        if a != b && !expected.contains (r, s) then expected := (r, s) :: expected
    let found := result.changes.map fun c => (c.before.map (·.id), c.after.map (·.id))
    check s!"{name} lists every pair once"
      (found.length == expected.length && expected.all found.contains)
      s!"expected {repr expected}, got {repr found}"
    for c in result.changes do
      let outcomes := resolved.map (outcome c.packet)
      let claimed := ((c.effect.opposite, c.before.map (·.id)), (c.effect, c.after.map (·.id)))
      check s!"{name} packet" (outcomes.contains claimed)
      let certain := c.certain before after
      if certain then check s!"{name} certain change" (outcomes.all (· == claimed))
      kinds := (if certain then "certain" else "possible") :: kinds
    if found.isEmpty then kinds := "none" :: kinds
  for kind in ["certain", "possible", "none"] do
    let n := (kinds.filter (· == kind)).length
    check s!"seed {seed} produces '{kind}' changes" (n * 10 ≥ count) s!"only {n} of {count}"

/-- Versions of iptables rules. The numbers of the conditions are the marks that the rules look at. -/
def importComparisons (seed count : Nat) : TestM Unit := do
  let mut gen := mkStdGen seed
  let mut real := 0
  let mut same := 0
  let mut extra := 0
  for i in [0:count] do
    let make : Gen (Family × Bool × Rules × Rules) := do
      let family ← choose [Family.ipv4, .ipv6]
      let rules ← (Array.range 4).mapM fun c => do
        (Array.range ((← pick 4) + 1)).mapM fun _ => randomStep family c
      -- Several edits, mostly in the chain where packets start, so that many versions differ.
      let mut others := rules
      for _ in [0:(← pick 4) + 1] do
        let chain ← choose [0, 0, 0, 1, 2, 3]
        let steps := others[chain]!
        let at' ← pick (steps.size + 1)
        let step ← randomStep family chain
        others := others.set! chain <| match ← pick 3 with
          | 0 => steps.eraseIdxIfInBounds at'
          | 1 => steps.setIfInBounds at' step
          | _ => steps.insertIdx! at' step
      return (family, (← pick 2) == 0, rules, others)
    let ((family, accept, rules, others), next) := make.run gen
    gen := next
    let default : Action := if accept then .allow else .deny
    let name := s!"import comparison {seed}/{i}"
    let read (rules : Rules) := Iptables.read (rulesetText family accept rules) { input := some "eth0" }
    let (.ok a, .ok b) := (read rules, read others) | check name false "import failed"
    let result := compared a.policy b.policy
    check s!"{name} is complete" result.complete
    let matchers (rules : Rules) := (rules.flatMap (·.map (·.matcher))).toList
    let mut effects : List Action := []
    for p in cells family.only (matchers rules ++ matchers others) do
      for world in [0:8] do
        let old := (follow rules world.testBit p 5 0).getD default
        let new := (follow others world.testBit p 5 0).getD default
        if old != new && !effects.contains new then effects := new :: effects
    let text := s!"{rulesetText family accept rules}\n{rulesetText family accept others}"
    for effect in [Action.allow, .deny] do
      let listed := result.changes.any (·.effect == effect)
      if effects.contains effect then check s!"{name} finds the change" listed text
      else if listed then
        extra := extra + 1
        -- Only a condition that is known in part can make a change look possible.
        check s!"{name} is not sure" (result.changes.all fun c =>
          c.effect != effect || !c.certain a.policy b.policy) text
    if effects.isEmpty then same := same + 1 else real := real + 1
  IO.println s!"  {real} real changes, {same} without, {extra} listed as possible only"
  check s!"seed {seed} produces changes" (real * 4 ≥ count)
  check s!"seed {seed} produces equal versions" (same * 4 ≥ count)
  check s!"seed {seed} rarely lists changes that cannot happen" (extra * 10 ≤ count)

private def tcp (i : Nat) (action : Action) (source destination ports : Interval) : Rule :=
  { id := s!"r{i}", action
    matcher := { Matcher.everything .ipv4 with
      protocols := [.single Protocol.tcp], source := [source], destination := [destination]
      destinationPorts := [ports] } }

private def measure (name : String) (before after : Policy) (maxMs : Nat)
    (expected : Option (Bool × Nat)) : TestM Unit := do
  let start ← IO.monoMsNow
  let r := compared before after
  IO.println s!"  {name}: work {workLimit - r.fuel}, {r.changes.length} changes, complete: {r.complete}"
  let elapsed := (← IO.monoMsNow) - start
  IO.println s!"  {name}: {elapsed} ms"
  check s!"{name} within {maxMs} ms" (elapsed ≤ maxMs) s!"{elapsed} ms"
  if let some e := expected then equal name (r.complete, r.changes.length) e

/-- Large versions. The budget must suffice for realistic ones and end the hostile ones. -/
def comparisonLimits : TestM Unit := do
  let every : Interval := Family.ipv4.addresses
  let anyPort : Interval := ⟨0, maxPort⟩
  let network (i : Nat) : Interval := ⟨i * 65536, i * 65536 + 65535⟩
  let mixed (n : Nat) : List Rule := (List.range n).map fun i =>
    tcp i (if i % 3 = 0 then .deny else .allow) (network (i % 37 * 256)) (network (i % 41 * 256))
      ⟨i, i + 20⟩
  let last (action : Action) : Rule := { id := "last", action, matcher := .everything .ipv4 }
  let changed (rules : List Rule) : List Rule := rules.eraseIdx 292
  for n in [300, 1000] do
    measure s!"{n} rules, one removed" (version .deny (mixed n)) (version .deny (changed (mixed n)))
      20000 none
  measure "1000 rules, nothing changed" (version .deny (mixed 1000)) (version .deny (mixed 1000))
    20000 (some (true, 0))
  let blocked := (List.range 999).map fun i => tcp i .deny (network (3 * i)) every anyPort
  measure "blocklist, default allow" (version .allow blocked) (version .allow (changed blocked))
    20000 (some (true, 1))
  measure "blocklist, final allow" (version .deny (blocked ++ [last .allow]))
    (version .deny (changed blocked ++ [last .allow])) 20000 none
  measure "opposite defaults" (version .allow blocked) (version .deny blocked) 20000 none
  let shifted (k n : Nat) : List Rule := (List.range n).map fun i =>
    tcp i (if i % 2 = 0 then .deny else .allow) ⟨i * 1000 + k, i * 1000 + 700000⟩
      ⟨i * 7000 + k, i * 7000 + 900000⟩ ⟨i * 7 + k, i * 7 + 30000⟩
  measure "fragmenting" (version .deny (shifted 0 1000)) (version .deny (shifted 3 1000)) 20000 none
  -- Addresses of IPv6 do not fit in a machine word.
  let far (rules : List Rule) : List Rule := rules.map fun r =>
    let moved (is : List Interval) : List Interval :=
      is.map fun i => ⟨i.lo + firstIPv6 + 2 ^ 125, i.hi + firstIPv6 + 2 ^ 125⟩
    { r with matcher := { r.matcher with
        source := moved r.matcher.source, destination := moved r.matcher.destination } }
  measure "fragmenting, IPv6" (version .deny (far (shifted 0 1000)) .ipv6)
    (version .deny (far (shifted 3 1000)) .ipv6) 20000 none
  let many (action : Nat → Action) : List Rule := (List.range 1000).map fun i =>
    { tcp i (action i) (network i) every anyPort with conditional := i % 2 = 0 }
  measure "everything reversed" (version .deny (many fun i => if i % 2 = 0 then .allow else .deny))
    (version .deny (many fun i => if i % 2 = 0 then .deny else .allow)) 20000 none
  let conditional (c : String) : List Rule := (List.range 1000).map fun i =>
    { id := s!"r{i}", action := if i % 2 = 0 then .allow else .deny, matcher := .everything .ipv4
      conditional := true, condition := s!"{c}{i}" }
  measure "conditional" (version .deny (conditional "a")) (version .deny (conditional "b")) 20000 none

end Tests
