import ConfigGuard.Search

/-!
# Unreachable and redundant rules

`dropUnreachable` removes the rules that never decide a packet, and `dropRedundant` removes the
rules whose removal changes no decision. The rules removed by both passes can be removed together:
`prune_equivalent` proves that the remaining policy decides every packet as the original does.
-/

namespace ConfigGuard

section
variable {default : Action} {before after : List Rule} {r : Rule} {p : Packet}

/-- A rule can go when the rules after it already give the same action to the packets it decides. -/
theorem evaluate_remove
    (h : (∀ q ∈ before, ¬ q.matcher.Matches p) → r.matcher.Matches p →
      evaluate default after p = r.action) :
    evaluate default (before ++ r :: after) p = evaluate default (before ++ after) p := by
  by_cases hb : ∃ q ∈ before, q.matcher.Matches p
  · rw [evaluate_append_of_match (default' := default) hb,
      evaluate_append_of_match (default' := default) hb]
  · have hb' : ∀ q ∈ before, ¬ q.matcher.Matches p := fun q hq hm => hb ⟨q, hq, hm⟩
    rw [evaluate_append_of_no_match hb', evaluate_append_of_no_match hb']
    by_cases hr : r.matcher.Matches p
    · rw [evaluate_cons_of_matches hr, h hb' hr]
    · rw [evaluate_cons_of_not_matches hr]

end

/-- What is known about a yes-or-no question after a bounded computation. -/
inductive Answer
  | yes
  | no
  | unknown
deriving Repr, DecidableEq, Inhabited

/-- Whether `before` matches every well-formed packet that `m` matches. -/
def covered (fuel : Nat) (before : List Rule) (m : Matcher) : Nat × Answer :=
  match undecided fuel before m with
  | (fuel, none) => (fuel, .unknown)
  | (fuel, some rest) =>
    match rest.packet? with
    | .absent => (fuel, .yes)
    | .found _ => (fuel, .no)
    | .exhausted => (fuel, .unknown)

/-- Soundness of shadowing: a covered rule is never the first match. -/
theorem covered_yes {fuel : Nat} {before : List Rule} {m : Matcher}
    (h : (covered fuel before m).2 = .yes) {p : Packet} (hw : p.WellFormed) (hm : m.Matches p) :
    ∃ q ∈ before, q.matcher.Matches p := by
  unfold covered at h
  split at h
  · contradiction
  · rename_i rest heq
    split at h
    · rename_i hn
      apply Classical.byContradiction
      intro hc
      exact Region.packet?_absent hn _ ((mem_undecided (by rw [heq])).mpr
        ⟨⟨hw, hm⟩, fun q hq hqm => hc ⟨q, hq, hqm⟩⟩)
    · contradiction
    · contradiction

/-- Exactness of shadowing: a rule that is not covered decides at least one packet. -/
theorem covered_no {fuel : Nat} {before : List Rule} {m : Matcher}
    (h : (covered fuel before m).2 = .no) :
    ∃ p : Packet, p.WellFormed ∧ m.Matches p ∧ ∀ q ∈ before, ¬ q.matcher.Matches p := by
  unfold covered at h
  split at h
  · contradiction
  · rename_i rest heq
    split at h
    · contradiction
    · rename_i p hp
      have hr := (mem_undecided (by rw [heq])).mp (Region.packet?_found hp)
      exact ⟨p, hr.1.1, hr.1.2, hr.2⟩
    · contradiction

/-- Whether the policy decides every packet the same way without `r`. -/
def removable (default : Action) (fuel : Nat) (before : List Rule) (r : Rule)
    (after : List Rule) : Nat × Answer :=
  match undecided fuel before r.matcher with
  | (fuel, none) => (fuel, .unknown)
  | (fuel, some decided) =>
    let cost := r.matcher.relevantCost after
    if fuel < cost then (fuel, .unknown)
    else
      match search default r.action.opposite (fuel - cost) decided (r.matcher.relevant after) with
      | (fuel, .absent) => (fuel, .yes)
      | (fuel, .found _) => (fuel, .no)
      | (fuel, .exhausted) => (fuel, .unknown)

theorem removable_yes {default : Action} {fuel : Nat} {before after : List Rule} {r : Rule}
    (h : (removable default fuel before r after).2 = .yes) {p : Packet} (hw : p.WellFormed) :
    evaluate default (before ++ r :: after) p = evaluate default (before ++ after) p := by
  unfold removable at h
  split at h
  · contradiction
  · rename_i decided heq
    simp only at h
    split at h
    · contradiction
    · split at h
      · rename_i hs
        refine evaluate_remove fun hb hr => ?_
        have hd := (mem_undecided (by rw [heq])).mpr ⟨⟨hw, hr⟩, hb⟩
        have := search_absent (by rw [hs]) hd
        rw [Matcher.evaluate_relevant hr] at this
        have := Action.ne_iff_eq_opposite.mp this
        rw [this]
        cases r.action <;> rfl
      · contradiction
      · contradiction

/-- The outcome of a pruning pass. -/
structure Pruned where
  fuel : Nat
  /-- The remaining rules, in order. -/
  kept : List Rule
  /-- The removed rules. -/
  dropped : List Rule := []
  /-- Rules that were kept only because the budget ran out. -/
  unresolved : List Rule := []
deriving Inhabited

/-- Removes, front to back, the rules covered by the rules kept so far. -/
def dropUnreachable (fuel : Nat) (kept : List Rule) : List Rule → Pruned
  | [] => { fuel, kept }
  | r :: rules =>
    match covered fuel kept r.matcher with
    | (fuel, .yes) =>
      let out := dropUnreachable fuel kept rules
      { out with dropped := r :: out.dropped }
    | (fuel, .no) => dropUnreachable fuel (kept ++ [r]) rules
    | (fuel, .unknown) =>
      let out := dropUnreachable fuel (kept ++ [r]) rules
      { out with unresolved := r :: out.unresolved }

theorem dropUnreachable_equivalent (default : Action) {p : Packet} (hw : p.WellFormed)
    (rules : List Rule) (fuel : Nat) (kept : List Rule) :
    evaluate default (dropUnreachable fuel kept rules).kept p =
      evaluate default (kept ++ rules) p := by
  induction rules generalizing fuel kept with
  | nil => simp [dropUnreachable]
  | cons r rules ih =>
    rw [dropUnreachable]
    split
    · rename_i heq
      simp only [ih]
      refine (evaluate_remove fun hb hr => ?_).symm
      obtain ⟨q, hq, hm⟩ := covered_yes (by rw [heq]) hw hr
      exact absurd hm (hb q hq)
    · simp [ih]
    · simp [ih]

/-- Removes, back to front, the rules that are redundant given the rules kept so far. -/
def dropRedundant (default : Action) (fuel : Nat) : List Rule → List Rule → Pruned
  | [], after => { fuel, kept := after }
  | r :: reversedBefore, after =>
    match removable default fuel reversedBefore.reverse r after with
    | (fuel, .yes) =>
      let out := dropRedundant default fuel reversedBefore after
      { out with dropped := r :: out.dropped }
    | (fuel, .no) => dropRedundant default fuel reversedBefore (r :: after)
    | (fuel, .unknown) =>
      let out := dropRedundant default fuel reversedBefore (r :: after)
      { out with unresolved := r :: out.unresolved }

theorem dropRedundant_equivalent {default : Action} {p : Packet} (hw : p.WellFormed)
    (reversedBefore : List Rule) (fuel : Nat) (after : List Rule) :
    evaluate default (dropRedundant default fuel reversedBefore after).kept p =
      evaluate default (reversedBefore.reverse ++ after) p := by
  induction reversedBefore generalizing fuel after with
  | nil => simp [dropRedundant]
  | cons r reversedBefore ih =>
    rw [dropRedundant]
    split
    · rename_i heq
      simp only [ih, List.reverse_cons, List.append_assoc, List.singleton_append]
      exact (removable_yes (by rw [heq]) hw).symm
    · simp [ih]
    · simp [ih]

/-- Both passes. The first result holds the unreachable rules, the second the redundant ones. -/
def prune (default : Action) (fuel : Nat) (rules : List Rule) : Pruned × Pruned :=
  let first := dropUnreachable fuel [] rules
  (first, dropRedundant default first.fuel first.kept.reverse [])

/-- Removing every reported rule at once changes no decision. -/
theorem prune_equivalent (default : Action) (fuel : Nat) (rules : List Rule) {p : Packet}
    (hw : p.WellFormed) :
    evaluate default (prune default fuel rules).2.kept p = evaluate default rules p := by
  simp only [prune]
  rw [dropRedundant_equivalent hw]
  simp only [List.reverse_reverse, List.append_nil]
  rw [dropUnreachable_equivalent default hw]
  rfl

/--
Removes the rules picked by `may` that earlier unconditional rules cover. `before` has the rules kept
so far. A rule stays if the budget runs out.
-/
def dropCovered (may : Rule → Bool) (fuel : Nat) (before : List Rule) : List Rule → List Rule
  | [] => []
  | r :: rules =>
    if may r then
      match covered fuel (before.filter (!·.conditional)) r.matcher with
      | (fuel, .yes) => dropCovered may fuel before rules
      | (fuel, _) => r :: dropCovered may fuel (before ++ [r]) rules
    else r :: dropCovered may fuel (before ++ [r]) rules

private theorem dropCovered_append (default : Action) (applies may : Rule → Bool) {p : Packet}
    (hw : p.WellFormed) (rules : List Rule) : ∀ (fuel : Nat) (before : List Rule),
    evaluate default (resolve applies (before ++ dropCovered may fuel before rules)) p =
      evaluate default (resolve applies (before ++ rules)) p := by
  induction rules with
  | nil => intro fuel before; rfl
  | cons r rules ih =>
    have keep (fuel : Nat) (before : List Rule) :
        evaluate default (resolve applies (before ++ r :: dropCovered may fuel (before ++ [r]) rules)) p =
          evaluate default (resolve applies (before ++ r :: rules)) p := by
      simpa using ih fuel (before ++ [r])
    intro fuel before
    unfold dropCovered
    split
    · split
      · rename_i heq
        rw [ih]
        simp only [resolve, List.filter_append, List.filter_cons]
        split
        · refine (evaluate_remove fun hb hr => ?_).symm
          obtain ⟨q, hq, hm⟩ := covered_yes (by rw [heq]) hw hr
          simp only [List.mem_filter] at hq
          exact absurd hm (hb q (by simp_all [List.mem_filter]))
        · rfl
      · exact keep _ _
    · exact keep _ _

/-- Without these rules, every packet is decided as before, whichever conditional rules apply. -/
theorem dropCovered_equivalent (default : Action) (applies may : Rule → Bool) (fuel : Nat)
    (rules : List Rule) {p : Packet} (hw : p.WellFormed) :
    evaluate default (resolve applies (dropCovered may fuel [] rules)) p =
      evaluate default (resolve applies rules) p := by
  simpa using dropCovered_append default applies may hw rules fuel []

end ConfigGuard
