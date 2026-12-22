import ConfigGuard.Chain
import ConfigGuard.Policy
import ConfigGuard.Search

/-!
# Comparing two versions of a policy

`comparePolicies` lists every pair of rules, one from each version, that decide some packet
differently, each with such a packet. `comparePolicies_sound` proves that the packets are real, and
`comparePolicies_complete` that no pair is missing.

Conditional rules are compared under the same possibilities: a rule applies to a packet in one version
exactly if a rule with the same condition does in the other. A rule that did not change is therefore
not a difference, although nobody knows when it applies.
-/

namespace ConfigGuard

/-- What identifies a condition: its text or, without one, the rule that has it. -/
abbrev Key := String × String

def Rule.key (r : Rule) : Key := if r.condition.isEmpty then (r.id, "") else ("", r.condition)

/-- The rule that decides a packet when `holds` tells which conditions hold; `none` is the default. -/
def decider (holds : Key → Bool) (rules : List Rule) (p : Packet) : Option Rule :=
  decidingRule (resolve (fun r => holds r.key) rules) p

/-- The action of a deciding rule. -/
def actionOf (default : Action) (d : Option Rule) : Action := (d.map (·.action)).getD default

namespace Compare

/-- Whether a rule applies to every packet that it matches once the conditions `known` hold. -/
def certain (known : List Key) (r : Rule) : Bool := !r.conditional || known.contains r.key

/-- A way to decide packets: the rules that come first, and the rule that decides. -/
abbrev Way := List Rule × Option Rule

/-- The ways in which `rules` decide a packet with `action`. The rules in `before` come first. -/
def ways (default action : Action) (before : List Rule) : List Rule → List Way
  | [] => if default = action then [(before, none)] else []
  | r :: rules =>
    let rest := ways default action (r :: before) rules
    if r.action = action then (before, some r) :: rest else rest

/-- What a deciding rule matches. The default action can decide any packet of the families. -/
def matcherOf (fs : Families) : Option Rule → Matcher
  | none => .everything fs
  | some r => r.matcher

/-- The conditions that hold when both rules decide a packet. -/
def conditionsOf (x y : Option Rule) : List Key :=
  ((x.toList ++ y.toList).filter (·.conditional)).map (·.key)

/-- Whether one of the rules certainly takes everything that `m` matches, judged by equality alone. -/
def taken (known : List Key) (m : Matcher) (rules : List Rule) : Bool :=
  rules.any fun r => decide (r.matcher = m) && certain known r

/-- Looks for a packet that is decided in both ways at once. -/
def overlap (fs : Families) (fuel : Nat) (x y : Way) : Nat × Search :=
  let mx := matcherOf fs x.2
  let my := matcherOf fs y.2
  let known := conditionsOf x.2 y.2
  let scan := (x.1.length + y.1.length) / 8 + 1
  if fuel < scan then (0, .exhausted)
  -- Most rules are the same in both versions, which this notices without any search.
  else if taken known my x.1 || taken known mx y.1 then (fuel - scan, .absent)
  else
    let m := mx.inter my
    let cost := scan + mx.meetsCost my + m.boxCount
    if maxRegionBoxes < m.boxCount then (fuel - scan - mx.meetsCost my, .exhausted)
    else if fuel < cost then (0, .exhausted)
    else match undecided (fuel - cost) ((x.1 ++ y.1).filter (certain known)) m with
      | (fuel, none) => (fuel, .exhausted)
      | (fuel, some r) => (fuel, r.packet?)

/-- A packet that one version allows and the other denies. -/
structure Difference where
  packet : Packet
  allowedBy : Option Rule
  deniedBy : Option Rule
deriving Repr, Inhabited

structure Differences where
  fuel : Nat
  list : List Difference := []
  /-- Whether nothing was left out because the budget ran out. -/
  complete : Bool := true
deriving Inhabited

/-- Fuel for one listed difference, which bounds the size of the result. -/
def differenceCost : Nat := 10000

/-- The packets that are allowed in the way `x` and denied in one of the given ways. -/
def deniedElsewhere (fs : Families) (fuel : Nat) (x : Way) : List Way → Differences
  | [] => { fuel }
  | y :: ys =>
    if fuel = 0 then { fuel, complete := false }
    else match overlap fs fuel x y with
      | (fuel, .found p) =>
        let rest := deniedElsewhere fs (fuel - differenceCost) x ys
        { rest with list := ⟨p, x.2, y.2⟩ :: rest.list }
      | (fuel, .absent) => deniedElsewhere fs fuel x ys
      | (fuel, .exhausted) => { deniedElsewhere fs fuel x ys with complete := false }

/-- The packets that are allowed in one of the given ways and denied by `rules`. -/
def allowedOnly (fs : Families) (default : Action) (rules : List Rule) (fuel : Nat) : List Way → Differences
  | [] => { fuel }
  | x :: xs =>
    let m := matcherOf fs x.2
    let cost := m.relevantCost x.1 + m.relevantCost rules
    if fuel < cost then { fuel := 0, complete := false }
    else
      let first := deniedElsewhere fs (fuel - cost) (m.relevant x.1, x.2)
        (ways default .deny [] (m.relevant rules))
      let rest := allowedOnly fs default rules first.fuel xs
      { fuel := rest.fuel, list := first.list ++ rest.list
        complete := first.complete && rest.complete }

end Compare

/-- A packet that the versions decide differently, with the rules that decide it. -/
structure Change where
  packet : Packet
  before : Option Rule
  after : Option Rule
  /-- What the new version does with the packet. -/
  effect : Action
deriving Repr, Inhabited

structure Comparison where
  fuel : Nat
  /-- Newly allowed packets first. -/
  changes : List Change
  /-- Whether every change is listed. -/
  complete : Bool
deriving Inhabited

open Compare in
/-- Compares two policies about the same families. -/
def comparePolicies (fuel : Nat) (before after : Policy) : Comparison :=
  let gained := allowedOnly before.families before.defaultAction before.rules fuel
    (ways after.defaultAction .allow [] after.rules)
  let lost := allowedOnly before.families after.defaultAction after.rules gained.fuel
    (ways before.defaultAction .allow [] before.rules)
  { fuel := lost.fuel, complete := gained.complete && lost.complete
    changes := gained.list.map (fun d => ⟨d.packet, d.deniedBy, d.allowedBy, .allow⟩) ++
      lost.list.map fun d => ⟨d.packet, d.allowedBy, d.deniedBy, .deny⟩ }

namespace Compare

variable {fs : Families}

/-- No rule that certainly applies matches the packet. -/
private def Clear (known : List Key) (rules : List Rule) (p : Packet) : Prop :=
  ∀ q ∈ rules, certain known q = true → ¬ q.matcher.Matches p

/-- `d` can decide the packet when the conditions `known` hold. -/
private def Decides (known : List Key) (p : Packet) : List Rule → Option Rule → Prop
  | [], d => d = none
  | q :: rules, d => (q.matcher.Matches p ∧ d = some q) ∨
      ((certain known q = true → ¬ q.matcher.Matches p) ∧ Decides known p rules d)

private theorem decider_cons {holds : Key → Bool} {q : Rule} {rules : List Rule} {p : Packet} :
    decider holds (q :: rules) p =
      if (!q.conditional || holds q.key) = true ∧ q.matcher.Matches p then some q
      else decider holds rules p := by
  simp only [decider, decidingRule, resolve, List.filter_cons]
  by_cases hk : (!q.conditional || holds q.key) = true
  · by_cases hm : q.matcher.Matches p
    · simp [hk, hm, Matcher.test_iff.mpr hm]
    · have : q.matcher.test p = false := by simpa using fun ht => hm (Matcher.test_iff.mp ht)
      simp [hk, hm, this]
  · simp [hk]

private theorem decides_of_decider {holds : Key → Bool} {known : List Key} {rules : List Rule}
    {p : Packet} (h : ∀ k ∈ known, holds k = true) :
    Decides known p rules (decider holds rules p) := by
  induction rules with
  | nil => rfl
  | cons q rules ih =>
    rw [decider_cons]
    split
    · rename_i hq; exact Or.inl ⟨hq.2, rfl⟩
    · rename_i hq
      refine Or.inr ⟨fun hc hm => hq ⟨?_, hm⟩, ih⟩
      simp only [certain, Bool.or_eq_true, List.contains_iff_mem] at hc ⊢
      exact hc.imp id (h _)

private theorem decider_of_decides {known : List Key} {rules : List Rule} {p : Packet}
    {d : Option Rule} (h : Decides known p rules d) (hd : ∀ r ∈ d, certain known r = true) :
    decider known.contains rules p = d := by
  induction rules with
  | nil => exact h.symm
  | cons q rules ih =>
    rw [decider_cons]
    rcases h with ⟨hm, rfl⟩ | ⟨hn, h⟩
    · exact ite_eq_left ⟨hd q rfl, hm⟩
    · rw [ite_eq_right fun hc => hn hc.1 hc.2]
      exact ih h

private theorem of_mem_ways {default action : Action} {known : List Key} {p : Packet} {w : Way}
    {before rules : List Rule} (hw : w ∈ ways default action before rules)
    (hc : Clear known w.1 p) (hm : ∀ r ∈ w.2, r.matcher.Matches p) :
    Clear known before p ∧ Decides known p rules w.2 ∧ actionOf default w.2 = action := by
  induction rules generalizing before with
  | nil =>
    simp only [ways] at hw
    split at hw
    · rename_i ha
      simp only [List.mem_singleton] at hw
      subst hw
      exact ⟨hc, rfl, ha⟩
    · simp at hw
  | cons r rules ih =>
    have later (hw : w ∈ ways default action (r :: before) rules) :
        Clear known before p ∧ Decides known p (r :: rules) w.2 ∧
          actionOf default w.2 = action := by
      obtain ⟨h1, h2, h3⟩ := ih hw
      exact ⟨fun q hq => h1 q (List.mem_cons_of_mem _ hq),
        Or.inr ⟨h1 r List.mem_cons_self, h2⟩, h3⟩
    simp only [ways] at hw
    split at hw
    · rename_i ha
      rcases List.mem_cons.mp hw with rfl | hw
      · exact ⟨hc, Or.inl ⟨hm r rfl, rfl⟩, ha⟩
      · exact later hw
    · exact later hw

private theorem exists_way {default action : Action} {known : List Key} {p : Packet}
    {before rules : List Rule} {d : Option Rule} (hb : Clear known before p)
    (hd : Decides known p rules d) (ha : actionOf default d = action) :
    ∃ b, (b, d) ∈ ways default action before rules ∧ Clear known b p := by
  induction rules generalizing before with
  | nil =>
    cases hd
    have : default = action := ha
    exact ⟨before, by simp [ways, this], hb⟩
  | cons r rules ih =>
    rcases hd with ⟨hm, rfl⟩ | ⟨hn, hd⟩
    · have : r.action = action := ha
      exact ⟨before, by simp [ways, this], hb⟩
    · have hb' : Clear known (r :: before) p := by
        intro q hq
        rcases List.mem_cons.mp hq with rfl | hq
        · exact hn
        · exact hb q hq
      obtain ⟨b, hmem, hc⟩ := ih hb' hd
      refine ⟨b, ?_, hc⟩
      simp only [ways]
      split
      · exact List.mem_cons_of_mem _ hmem
      · exact hmem

private theorem matches_of_matcherOf {d : Option Rule} {p : Packet}
    (h : (matcherOf fs d).Matches p) : ∀ r ∈ d, r.matcher.Matches p := by
  rintro r ⟨⟩
  exact h

private theorem matcherOf_matches {d : Option Rule} {p : Packet} (hp : p.WellFormed)
    (hf : fs.Has p) (h : ∀ r ∈ d, r.matcher.Matches p) : (matcherOf fs d).Matches p := by
  cases d with
  | none => exact Matcher.test_iff.mp (Matcher.everything_test hp hf)
  | some r => exact h r rfl

private theorem mem_undecided_both {known : List Key} {x y : Way} {fuel : Nat} {s : Region}
    {p : Packet} (h : (undecided fuel ((x.1 ++ y.1).filter (certain known))
      ((matcherOf fs x.2).inter (matcherOf fs y.2))).2 = some s) :
    s.Mem p.toPoint ↔ p.WellFormed ∧ ((matcherOf fs x.2).Matches p ∧ (matcherOf fs y.2).Matches p) ∧
      Clear known x.1 p ∧ Clear known y.1 p := by
  have hi : ((matcherOf fs x.2).inter (matcherOf fs y.2)).Matches p ↔
      (matcherOf fs x.2).Matches p ∧ (matcherOf fs y.2).Matches p := by
    rw [← Matcher.test_iff, Matcher.test_inter, Bool.and_eq_true, Matcher.test_iff,
      Matcher.test_iff]
  rw [mem_undecided h, hi, and_assoc]
  refine and_congr_right fun _ => and_congr_right fun _ => ?_
  simp only [Clear, List.mem_filter, List.mem_append]
  constructor
  · exact fun h => ⟨fun q hq hc => h q ⟨Or.inl hq, hc⟩, fun q hq hc => h q ⟨Or.inr hq, hc⟩⟩
  · rintro ⟨h1, h2⟩ q ⟨hq | hq, hc⟩
    · exact h1 q hq hc
    · exact h2 q hq hc

private theorem overlap_found {fuel : Nat} {x y : Way} {p : Packet}
    (h : (overlap fs fuel x y).2 = .found p) :
    p.WellFormed ∧ ((matcherOf fs x.2).Matches p ∧ (matcherOf fs y.2).Matches p) ∧
      Clear (conditionsOf x.2 y.2) x.1 p ∧ Clear (conditionsOf x.2 y.2) y.1 p := by
  simp only [overlap] at h
  repeat' split at h
  all_goals try contradiction
  rename_i heq
  exact (mem_undecided_both (by rw [heq])).mp (Region.packet?_found h)

private theorem not_taken {known : List Key} {m : Matcher} {rules : List Rule} {p : Packet}
    (hc : Clear known rules p) (hm : m.Matches p) : taken known m rules = false := by
  simp only [taken, List.any_eq_false, Bool.and_eq_true, decide_eq_true_eq, not_and]
  rintro r hr rfl hk
  exact hc r hr hk hm

private theorem overlap_absent {fuel : Nat} {x y : Way} {p : Packet}
    (h : (overlap fs fuel x y).2 = .absent) (hp : p.WellFormed)
    (hx : (matcherOf fs x.2).Matches p) (hy : (matcherOf fs y.2).Matches p)
    (cx : Clear (conditionsOf x.2 y.2) x.1 p) (cy : Clear (conditionsOf x.2 y.2) y.1 p) : False := by
  simp only [overlap, not_taken cx hy, not_taken cy hx] at h
  repeat' split at h
  all_goals try contradiction
  rename_i heq
  exact Region.packet?_absent h _
    ((mem_undecided_both (by rw [heq])).mpr ⟨hp, ⟨hx, hy⟩, cx, cy⟩)

private theorem deniedElsewhere_sound {fuel : Nat} {x : Way} {ys : List Way} {d : Difference}
    (h : d ∈ (deniedElsewhere fs fuel x ys).list) :
    ∃ y ∈ ys, d.allowedBy = x.2 ∧ d.deniedBy = y.2 ∧
      ∃ fuel, (overlap fs fuel x y).2 = .found d.packet := by
  induction ys generalizing fuel with
  | nil => simp [deniedElsewhere] at h
  | cons y ys ih =>
    have later {fuel : Nat} (h : d ∈ (deniedElsewhere fs fuel x ys).list) :
        ∃ z ∈ y :: ys, d.allowedBy = x.2 ∧ d.deniedBy = z.2 ∧
          ∃ fuel, (overlap fs fuel x z).2 = .found d.packet := by
      obtain ⟨z, hz, h⟩ := ih h
      exact ⟨z, List.mem_cons_of_mem _ hz, h⟩
    rw [deniedElsewhere] at h
    split at h
    · simp at h
    · split at h
      · rename_i heq
        rcases List.mem_cons.mp h with rfl | h
        · exact ⟨y, List.mem_cons_self, rfl, rfl, fuel, by rw [heq]⟩
        · exact later h
      · exact later h
      · exact later h

private theorem deniedElsewhere_complete {fuel : Nat} {x y : Way} {ys : List Way} {p : Packet}
    (h : (deniedElsewhere fs fuel x ys).complete = true) (hy : y ∈ ys) (hp : p.WellFormed)
    (mx : (matcherOf fs x.2).Matches p) (my : (matcherOf fs y.2).Matches p)
    (cx : Clear (conditionsOf x.2 y.2) x.1 p) (cy : Clear (conditionsOf x.2 y.2) y.1 p) :
    ∃ d ∈ (deniedElsewhere fs fuel x ys).list, d.allowedBy = x.2 ∧ d.deniedBy = y.2 := by
  induction ys generalizing fuel with
  | nil => simp at hy
  | cons z ys ih =>
    rw [deniedElsewhere] at h ⊢
    split at h
    · simp at h
    · rename_i hf
      rw [ite_eq_right hf]
      split at h
      · rename_i heq
        rcases List.mem_cons.mp hy with rfl | hy
        · exact ⟨_, List.mem_cons_self, rfl, rfl⟩
        · obtain ⟨d, hd, h⟩ := ih h hy
          exact ⟨d, List.mem_cons_of_mem _ hd, h⟩
      · rename_i heq
        rcases List.mem_cons.mp hy with rfl | hy
        · exact (overlap_absent (by rw [heq]) hp mx my cx cy).elim
        · exact ih h hy
      · simp at h

private theorem clear_relevant {known : List Key} {m : Matcher} {rules : List Rule} {p : Packet}
    (hm : m.Matches p) : Clear known (m.relevant rules) p ↔ Clear known rules p := by
  simp only [Clear, Matcher.relevant, List.mem_filter]
  constructor
  · exact fun h r hr hc hp => h r ⟨hr, Matcher.meets_of_matches hm hp⟩ hc hp
  · exact fun h r hr => h r hr.1

private theorem decider_relevant {holds : Key → Bool} {m : Matcher} {rules : List Rule}
    {p : Packet} (hm : m.Matches p) :
    decider holds (m.relevant rules) p = decider holds rules p := by
  induction rules with
  | nil => rfl
  | cons q rules ih =>
    rw [decider_cons]
    simp only [Matcher.relevant, List.filter_cons] at ih ⊢
    split
    · rw [decider_cons, ih]
    · rename_i hn
      rw [ih, ite_eq_right fun hc => hn (Matcher.meets_of_matches hm hc.2)]

private theorem allowedOnly_sound {default default' : Action} {rules rules' : List Rule}
    {xs : List Way} (hxs : ∀ x ∈ xs, x ∈ ways default .allow [] rules) {fuel : Nat}
    {d : Difference} (h : d ∈ (allowedOnly fs default' rules' fuel xs).list) :
    d.packet.WellFormed ∧ actionOf default d.allowedBy = .allow ∧
      actionOf default' d.deniedBy = .deny ∧ ∃ holds,
        decider holds rules d.packet = d.allowedBy ∧
        decider holds rules' d.packet = d.deniedBy := by
  induction xs generalizing fuel with
  | nil => simp [allowedOnly] at h
  | cons x xs ih =>
    simp only [allowedOnly] at h
    split at h
    · simp at h
    · rcases List.mem_append.mp h with h | h
      · obtain ⟨y, hy, ha, hb, _, hf⟩ := deniedElsewhere_sound h
        obtain ⟨hp, ⟨mx, my⟩, cx, cy⟩ := overlap_found hf
        simp only at ha mx my cx cy
        rw [clear_relevant mx] at cx
        obtain ⟨_, dx, ax⟩ := of_mem_ways (hxs x List.mem_cons_self) cx
          (matches_of_matcherOf mx)
        obtain ⟨_, dy, ay⟩ := of_mem_ways hy cy (matches_of_matcherOf my)
        have known {r : Rule} (hr : r ∈ x.2 ∨ r ∈ y.2) :
            certain (conditionsOf x.2 y.2) r = true := by
          cases hc : r.conditional with
          | false => simp [certain, hc]
          | true =>
            simp only [certain, conditionsOf, Bool.or_eq_true, List.contains_iff_mem,
              List.mem_map, List.mem_filter, List.mem_append, Option.mem_toList]
            exact Or.inr ⟨r, ⟨hr, hc⟩, rfl⟩
        rw [ha, hb]
        refine ⟨hp, ax, ay, (conditionsOf x.2 y.2).contains, ?_, ?_⟩
        · exact decider_of_decides dx fun r hr => known (Or.inl hr)
        · rw [← decider_relevant mx]
          exact decider_of_decides dy fun r hr => known (Or.inr hr)
      · exact ih (fun x hx => hxs x (List.mem_cons_of_mem _ hx)) h

private theorem decider_matches {holds : Key → Bool} {rules : List Rule} {p : Packet} :
    ∀ r ∈ decider holds rules p,
      r.matcher.Matches p ∧ (r.conditional = true → holds r.key = true) := by
  induction rules with
  | nil => simp [decider, resolve, decidingRule]
  | cons q rules ih =>
    rw [decider_cons]
    split
    · rename_i h
      intro r hr
      cases hr
      exact ⟨h.2, fun hc => by simpa [hc] using h.1⟩
    · exact ih

private theorem allowedOnly_complete {default' : Action} {rules rules' b : List Rule}
    {holds : Key → Bool} {p : Packet} (hp : p.WellFormed) (hf : fs.Has p)
    (hk : ∀ k ∈ conditionsOf (decider holds rules p) (decider holds rules' p), holds k = true)
    (cb : Clear (conditionsOf (decider holds rules p) (decider holds rules' p)) b p)
    (hd : actionOf default' (decider holds rules' p) = .deny) {fuel : Nat} {xs : List Way}
    (hmem : (b, decider holds rules p) ∈ xs)
    (h : (allowedOnly fs default' rules' fuel xs).complete = true) :
    ∃ d ∈ (allowedOnly fs default' rules' fuel xs).list,
      d.allowedBy = decider holds rules p ∧ d.deniedBy = decider holds rules' p := by
  have matched (rules : List Rule) : (matcherOf fs (decider holds rules p)).Matches p :=
    matcherOf_matches hp hf fun r hr => (decider_matches r hr).1
  induction xs generalizing fuel with
  | nil => simp at hmem
  | cons x xs ih =>
    simp only [allowedOnly] at h ⊢
    split at h
    · simp at h
    · rename_i hf
      simp only [Bool.and_eq_true] at h
      rw [ite_eq_right hf]
      rcases List.mem_cons.mp hmem with rfl | hmem
      · have mx := matched rules
        have hr := decider_relevant (holds := holds) (rules := rules') mx
        have hdec := decides_of_decider (p := p)
          (rules := (matcherOf fs (decider holds rules p)).relevant rules') hk
        rw [hr] at hdec
        obtain ⟨c, hc, cc⟩ := exists_way (before := []) (by simp [Clear]) hdec hd
        obtain ⟨d, hd, h⟩ := deniedElsewhere_complete h.1 hc hp mx (matched rules')
          ((clear_relevant mx).mpr cb) cc
        exact ⟨d, List.mem_append_left _ hd, h⟩
      · obtain ⟨d, hd, h⟩ := ih hmem h.2
        exact ⟨d, List.mem_append_right _ hd, h⟩

private theorem missing_none {default default' : Action} {rules rules' : List Rule}
    {holds : Key → Bool} {p : Packet} (hp : p.WellFormed) (hf : fs.Has p) {fuel : Nat}
    (ha : actionOf default (decider holds rules p) = .allow)
    (hd : actionOf default' (decider holds rules' p) = .deny)
    (h : (allowedOnly fs default' rules' fuel (ways default .allow [] rules)).complete = true) :
    ∃ d ∈ (allowedOnly fs default' rules' fuel (ways default .allow [] rules)).list,
      d.allowedBy = decider holds rules p ∧ d.deniedBy = decider holds rules' p := by
  have hk : ∀ k ∈ conditionsOf (decider holds rules p) (decider holds rules' p),
      holds k = true := by
    simp only [conditionsOf, List.mem_map, List.mem_filter, List.mem_append, Option.mem_toList]
    rintro _ ⟨r, ⟨hr | hr, hc⟩, rfl⟩
    · exact (decider_matches r hr).2 hc
    · exact (decider_matches r hr).2 hc
  obtain ⟨b, hb, cb⟩ := exists_way (before := []) (by simp [Clear])
    (decides_of_decider (rules := rules) (p := p) hk) ha
  exact allowedOnly_complete hp hf hk cb hd hb h

end Compare

section
variable {fuel : Nat} {before after : Policy}

/-- `decider` names the rule whose action the policy applies. -/
theorem evaluate_resolve_eq (holds : Key → Bool) (default : Action) (rules : List Rule)
    (p : Packet) : evaluate default (resolve (fun r => holds r.key) rules) p =
      actionOf default (decider holds rules p) := evaluate_eq_decidingRule

/--
Every listed change is real: there is a possibility in which the two versions decide the packet by
the two rules, and with different actions.
-/
theorem comparePolicies_sound {c : Change} (h : c ∈ (comparePolicies fuel before after).changes) :
    c.packet.WellFormed ∧ actionOf after.defaultAction c.after = c.effect ∧
      actionOf before.defaultAction c.before = c.effect.opposite ∧ ∃ holds,
        decider holds before.rules c.packet = c.before ∧
        decider holds after.rules c.packet = c.after := by
  simp only [comparePolicies, List.mem_append, List.mem_map] at h
  rcases h with ⟨d, hd, rfl⟩ | ⟨d, hd, rfl⟩
  · obtain ⟨hp, ha, hd, holds, h1, h2⟩ := Compare.allowedOnly_sound (fun _ h => h) hd
    exact ⟨hp, ha, hd, holds, h2, h1⟩
  · obtain ⟨hp, ha, hd, holds, h1, h2⟩ := Compare.allowedOnly_sound (fun _ h => h) hd
    exact ⟨hp, hd, ha, holds, h1, h2⟩

/--
No change is missing from a complete comparison: whenever some possibility makes the versions decide
some packet of the families differently, the pair of rules that do so is listed.
-/
theorem comparePolicies_complete (h : (comparePolicies fuel before after).complete = true)
    (holds : Key → Bool) {p : Packet} (hp : p.WellFormed) (hf : before.families.Has p)
    (hd : actionOf before.defaultAction (decider holds before.rules p) ≠
      actionOf after.defaultAction (decider holds after.rules p)) :
    ∃ c ∈ (comparePolicies fuel before after).changes,
      c.before = decider holds before.rules p ∧ c.after = decider holds after.rules p := by
  simp only [comparePolicies, Bool.and_eq_true] at h
  simp only [comparePolicies, List.mem_append, List.mem_map]
  cases hb : actionOf before.defaultAction (decider holds before.rules p) <;>
    cases ha : actionOf after.defaultAction (decider holds after.rules p) <;>
    simp only [hb, ha, ne_eq, not_true_eq_false] at hd
  · obtain ⟨d, hd, h1, h2⟩ := Compare.missing_none hp hf hb ha h.2
    exact ⟨_, Or.inr ⟨d, hd, rfl⟩, h1, h2⟩
  · obtain ⟨d, hd, h1, h2⟩ := Compare.missing_none hp hf ha hb h.1
    exact ⟨_, Or.inl ⟨d, hd, rfl⟩, h2, h1⟩

/-- A complete comparison without changes: the versions decide every packet of the families alike. -/
theorem comparePolicies_same (h : (comparePolicies fuel before after).complete = true)
    (hn : (comparePolicies fuel before after).changes = []) (holds : Key → Bool) {p : Packet}
    (hp : p.WellFormed) (hf : before.families.Has p) :
    evaluate before.defaultAction (resolve (fun r => holds r.key) before.rules) p =
      evaluate after.defaultAction (resolve (fun r => holds r.key) after.rules) p := by
  rw [evaluate_resolve_eq, evaluate_resolve_eq]
  apply Classical.byContradiction
  intro hd
  obtain ⟨c, hc, _⟩ := comparePolicies_complete h holds hp hf hd
  simp [hn] at hc

end

/-- Whether the first rule that matches a packet is certain to apply. -/
def settled (rules : List Rule) (p : Packet) : Bool := (decidingRule rules p).all (!·.conditional)

/-- A settled packet is decided by the same rule whichever conditions hold. -/
theorem decider_of_settled {rules : List Rule} {p : Packet} (h : settled rules p = true)
    (holds : Key → Bool) : decider holds rules p = decidingRule rules p := by
  induction rules with
  | nil => rfl
  | cons q rules ih =>
    simp only [settled, decidingRule, decider, resolve, List.find?_cons, List.filter_cons]
      at h ih ⊢
    cases hm : q.matcher.test p with
    | true => simp_all
    | false => split <;> simp_all

/-- Whether a change happens whichever conditions hold. -/
def Change.certain (c : Change) (before after : Policy) : Bool :=
  settled before.rules c.packet && settled after.rules c.packet

theorem Change.certain_sound {fuel : Nat} {before after : Policy} {c : Change}
    (hc : c ∈ (comparePolicies fuel before after).changes)
    (h : c.certain before after = true) (holds : Key → Bool) :
    evaluate before.defaultAction (resolve (fun r => holds r.key) before.rules) c.packet =
        c.effect.opposite ∧
      evaluate after.defaultAction (resolve (fun r => holds r.key) after.rules) c.packet =
        c.effect := by
  simp only [Change.certain, Bool.and_eq_true] at h
  obtain ⟨_, ha, hb, holds', h1, h2⟩ := comparePolicies_sound hc
  rw [evaluate_resolve_eq, evaluate_resolve_eq, decider_of_settled h.1, decider_of_settled h.2,
    ← decider_of_settled h.1 holds', ← decider_of_settled h.2 holds', h1, h2]
  exact ⟨hb, ha⟩

end ConfigGuard
