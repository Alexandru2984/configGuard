import ConfigGuard.Eval

/-!
# Exact, bounded search

The questions asked by the analyzer have the form "is there a packet in this region that the
policy allows (or denies)?". `search` answers them by symbolic execution of the rule list, without
enumerating packets.

Work is limited by `fuel`, charged per pair of boxes processed. Running out gives `exhausted`, which
callers must report as inconclusive. The theorems say nothing about that outcome and guarantee
the other two.
-/

namespace ConfigGuard

/-- Regions with more boxes than this end the computation, which bounds memory. -/
def maxRegionBoxes : Nat := 20000

/-- `r` without the boxes `cs`. Returns the remaining fuel, and `none` when it ran out. -/
def Region.diffAll : Nat → Region → List Box → Nat × Option Region
  | fuel, r, [] => (fuel, some r)
  | fuel, r, c :: cs =>
    if r.isEmpty then (fuel, some [])
    else
      let cost := r.length
      if fuel < cost || maxRegionBoxes < cost then (fuel, none)
      else diffAll (fuel - cost) (r.diffBox c) cs

theorem Region.mem_diffAll {cs : List Box} {fuel : Nat} {r s : Region} {p : Point}
    (h : (r.diffAll fuel cs).2 = some s) : s.Mem p ↔ r.Mem p ∧ ∀ c ∈ cs, ¬ Box.Mem c p := by
  induction cs generalizing fuel r with
  | nil =>
    simp only [diffAll, Option.some.injEq] at h
    simp [h]
  | cons c cs ih =>
    rw [diffAll] at h
    split at h
    · rename_i he
      simp only [Option.some.injEq] at h
      have : r = [] := by simpa using he
      subst h; subst this
      simp [Region.Mem]
    · simp only at h
      split at h
      · contradiction
      · rw [ih h, Region.mem_diffBox]
        simp only [List.mem_cons, forall_eq_or_imp, and_assoc]

/-- `r` without the packets that match one of `rules`. -/
def Region.diffRules : Nat → Region → List Rule → Nat × Option Region
  | fuel, r, [] => (fuel, some r)
  | fuel, r, rule :: rules =>
    if r.isEmpty then (fuel, some [])
    else
      match r.diffAll fuel rule.matcher.boxes with
      | (fuel, some r) => diffRules fuel r rules
      | (fuel, none) => (fuel, none)

theorem Region.mem_diffRules {rules : List Rule} {fuel : Nat} {r s : Region} {p : Packet}
    (h : (r.diffRules fuel rules).2 = some s) :
    s.Mem p.toPoint ↔ r.Mem p.toPoint ∧ ∀ q ∈ rules, ¬ q.matcher.Matches p := by
  induction rules generalizing fuel r with
  | nil =>
    simp only [diffRules, Option.some.injEq] at h
    simp [h]
  | cons rule rules ih =>
    rw [diffRules] at h
    split at h
    · rename_i he
      simp only [Option.some.injEq] at h
      have : r = [] := by simpa using he
      subst h; subst this
      simp [Region.Mem]
    · split at h
      · rename_i heq
        rw [ih h, Region.mem_diffAll (by rw [heq])]
        have : (∀ c ∈ rule.matcher.boxes, ¬ Box.Mem c p.toPoint) ↔ ¬ rule.matcher.Matches p := by
          rw [← Matcher.mem_boxes]; simp [Region.Mem]
        rw [this]
        simp only [List.mem_cons, forall_eq_or_imp, and_assoc]
      · contradiction

/-- The outcome of a search. -/
inductive Search
  /-- A packet with the requested property. -/
  | found (p : Packet)
  /-- No such packet exists. -/
  | absent
  /-- The budget ran out; nothing is known. -/
  | exhausted
deriving Repr, DecidableEq, Inhabited

/--
Values that make evidence easy to read, used when the region permits them: documentation addresses
(RFC 5737), an ephemeral source port and HTTPS.
-/
def readable : List (List Nat) := [[], [3405803786], [3325256724], [40000], [443]]

/-- A packet of the region. The conversion fails only for regions that do not describe packets. -/
def Region.packet? (r : Region) : Search :=
  match r.point? readable with
  | none => .absent
  | some q =>
    match Packet.ofPoint q with
    | some p => .found p
    | none => .exhausted

theorem Region.packet?_found {r : Region} {p : Packet} (h : r.packet? = .found p) :
    r.Mem p.toPoint := by
  unfold packet? at h
  split at h
  · contradiction
  · rename_i q hq
    split at h
    · rename_i p' hp
      cases h
      rw [← Packet.ofPoint_eq_some.mp hp]
      exact Region.point?_mem hq
    · contradiction

theorem Region.packet?_absent {r : Region} (h : r.packet? = .absent) (q : Point) : ¬ r.Mem q := by
  unfold packet? at h
  split at h
  · rename_i hn; exact Region.not_mem_of_point?_none hn q
  · split at h <;> contradiction

/-- Looks for a packet of `r` that the policy handles with the action `target`. -/
def search (default target : Action) : Nat → Region → List Rule → Nat × Search
  | fuel, r, [] => (fuel, if default = target then r.packet? else .absent)
  | fuel, r, rule :: rules =>
    let boxes := rule.matcher.boxes
    let cost := r.length * boxes.length + 1
    if fuel < cost then (fuel, .exhausted)
    else if rule.action = target then
      match (r.inter boxes).packet? with
      | .found p => (fuel - cost, .found p)
      | .absent => search default target (fuel - cost) r rules
      | .exhausted => (fuel - cost, .exhausted)
    else
      match r.diffAll (fuel - cost) boxes with
      | (fuel, some r) => search default target fuel r rules
      | (fuel, none) => (fuel, .exhausted)

section
variable {default target : Action} {rules : List Rule} {fuel : Nat} {r : Region} {p : Packet}

/-- Soundness of counterexamples: a packet that is found is in the region and gets the action. -/
theorem search_found (h : (search default target fuel r rules).2 = .found p) :
    r.Mem p.toPoint ∧ evaluate default rules p = target := by
  induction rules generalizing fuel r with
  | nil =>
    simp only [search] at h
    split at h
    · rename_i hd; exact ⟨Region.packet?_found h, hd⟩
    · contradiction
  | cons rule rules ih =>
    simp only [search] at h
    split at h
    · contradiction
    · split at h
      · rename_i ha
        split at h
        · rename_i heq
          cases h
          have hm := Region.mem_inter.mp (Region.packet?_found heq)
          rw [evaluate_cons_of_matches (Matcher.mem_boxes.mp hm.2)]
          exact ⟨hm.1, ha⟩
        · rename_i heq
          have hr := ih h
          have hn : ¬ rule.matcher.Matches p := fun hm =>
            Region.packet?_absent heq _ (Region.mem_inter.mpr ⟨hr.1, Matcher.mem_boxes.mpr hm⟩)
          rw [evaluate_cons_of_not_matches hn]
          exact hr
        · contradiction
      · split at h
        · rename_i heq
          have hr := ih h
          have hd := (Region.mem_diffAll (by rw [heq])).mp hr.1
          have hn : ¬ rule.matcher.Matches p := fun hm => by
            obtain ⟨b, hb, hp⟩ := Matcher.mem_boxes.mpr hm
            exact hd.2 b hb hp
          rw [evaluate_cons_of_not_matches hn]
          exact ⟨hd.1, hr.2⟩
        · contradiction

/-- Completeness: when the search reports `absent`, no packet of the region gets the action. -/
theorem search_absent (h : (search default target fuel r rules).2 = .absent)
    (hp : r.Mem p.toPoint) : evaluate default rules p ≠ target := by
  induction rules generalizing fuel r with
  | nil =>
    simp only [search] at h
    split at h
    · exact absurd hp (Region.packet?_absent h _)
    · rename_i hd; exact hd
  | cons rule rules ih =>
    simp only [search] at h
    split at h
    · contradiction
    · split at h
      · split at h
        · contradiction
        · rename_i heq
          have hn : ¬ rule.matcher.Matches p := fun hm =>
            Region.packet?_absent heq _ (Region.mem_inter.mpr ⟨hp, Matcher.mem_boxes.mpr hm⟩)
          rw [evaluate_cons_of_not_matches hn]
          exact ih h hp
        · contradiction
      · rename_i ha
        split at h
        · rename_i heq
          by_cases hm : rule.matcher.Matches p
          · rw [evaluate_cons_of_matches hm]; exact ha
          · rw [evaluate_cons_of_not_matches hm]
            refine ih h ((Region.mem_diffAll (by rw [heq])).mpr ⟨hp, fun b hb hbp => hm ?_⟩)
            exact Matcher.mem_boxes.mp ⟨b, hb, hbp⟩
        · contradiction

end

/-- Looks for a well-formed packet that satisfies `m` and gets the action `target`. -/
def findPacket (default target : Action) (rules : List Rule) (m : Matcher) (fuel : Nat) :
    Nat × Search :=
  search default target fuel m.region rules

section
variable {default target : Action} {rules : List Rule} {m : Matcher} {fuel : Nat}

/-- Every reported counterexample is a real packet that the policy handles as claimed. -/
theorem findPacket_found {p : Packet}
    (h : (findPacket default target rules m fuel).2 = .found p) :
    p.WellFormed ∧ m.Matches p ∧ FirstMatch default rules p target := by
  have := search_found h
  have hm := Matcher.mem_region.mp this.1
  exact ⟨hm.1, hm.2, evaluate_eq_iff.mp this.2⟩

/-- Isolation: `absent` means that every matching packet gets the opposite action. -/
theorem findPacket_absent (h : (findPacket default target rules m fuel).2 = .absent)
    {p : Packet} (hw : p.WellFormed) (hm : m.Matches p) :
    FirstMatch default rules p target.opposite := by
  have := search_absent h (Matcher.mem_region.mpr ⟨hw, hm⟩)
  exact evaluate_eq_iff.mp (Action.ne_iff_eq_opposite.mp this)

end

end ConfigGuard
