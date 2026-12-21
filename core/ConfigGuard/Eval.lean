import ConfigGuard.Model

/-!
# Policy evaluation

`FirstMatch` states what an ordered first-match policy means. `evaluate` computes it.
-/

namespace ConfigGuard

/--
The specification. Either some rule matches while every earlier rule does not, and its action
applies; or no rule matches, and the default action applies.
-/
def FirstMatch (default : Action) (rules : List Rule) (p : Packet) (a : Action) : Prop :=
  (∃ before r after, rules = before ++ r :: after ∧ (∀ q ∈ before, ¬ q.matcher.Matches p) ∧
      r.matcher.Matches p ∧ r.action = a) ∨
    ((∀ r ∈ rules, ¬ r.matcher.Matches p) ∧ default = a)

/-- The action that a policy applies to a packet. -/
def evaluate (default : Action) : List Rule → Packet → Action
  | [], _ => default
  | r :: rules, p => if r.matcher.test p then r.action else evaluate default rules p

/-- The rule that decides a packet, or `none` when the default action applies. -/
def decidingRule (rules : List Rule) (p : Packet) : Option Rule :=
  rules.find? fun r => r.matcher.test p

section
variable {default : Action} {rules : List Rule} {p : Packet} {a : Action}

theorem evaluate_cons_of_matches {r : Rule} (h : r.matcher.Matches p) :
    evaluate default (r :: rules) p = r.action := by
  simp [evaluate, Matcher.test_iff.mpr h]

theorem evaluate_cons_of_not_matches {r : Rule} (h : ¬ r.matcher.Matches p) :
    evaluate default (r :: rules) p = evaluate default rules p := by
  have : r.matcher.test p = false := by
    simpa using fun ht => h (Matcher.test_iff.mp ht)
  simp [evaluate, this]

/-- Default-action fallback. -/
theorem evaluate_of_no_match (h : ∀ r ∈ rules, ¬ r.matcher.Matches p) :
    evaluate default rules p = default := by
  induction rules with
  | nil => rfl
  | cons r rules ih =>
    rw [evaluate_cons_of_not_matches (h r (by simp))]
    exact ih fun q hq => h q (by simp [hq])

/-- Rules that do not match can be skipped. -/
theorem evaluate_append_of_no_match {before after : List Rule}
    (h : ∀ r ∈ before, ¬ r.matcher.Matches p) :
    evaluate default (before ++ after) p = evaluate default after p := by
  induction before with
  | nil => rfl
  | cons r before ih =>
    rw [List.cons_append, evaluate_cons_of_not_matches (h r (by simp))]
    exact ih fun q hq => h q (by simp [hq])

/-- Once some rule of a prefix matches, whatever follows the prefix is irrelevant. -/
theorem evaluate_append_of_match {before after : List Rule} {default' : Action}
    (h : ∃ r ∈ before, r.matcher.Matches p) :
    evaluate default (before ++ after) p = evaluate default' before p := by
  induction before with
  | nil => simp at h
  | cons r before ih =>
    by_cases hr : r.matcher.Matches p
    · rw [List.cons_append, evaluate_cons_of_matches hr, evaluate_cons_of_matches hr]
    · rw [List.cons_append, evaluate_cons_of_not_matches hr, evaluate_cons_of_not_matches hr]
      apply ih
      obtain ⟨q, hq, hm⟩ := h
      rcases List.mem_cons.mp hq with rfl | hq
      · exact absurd hm hr
      · exact ⟨q, hq, hm⟩

/-- The evaluator computes exactly the first-match specification. -/
theorem evaluate_eq_iff : evaluate default rules p = a ↔ FirstMatch default rules p a := by
  constructor
  · intro h
    induction rules with
    | nil => exact Or.inr ⟨by simp, h⟩
    | cons r rules ih =>
      by_cases hr : r.matcher.Matches p
      · rw [evaluate_cons_of_matches hr] at h
        exact Or.inl ⟨[], r, rules, rfl, by simp, hr, h⟩
      · rw [evaluate_cons_of_not_matches hr] at h
        rcases ih h with ⟨before, q, after, rfl, hb, hq, ha⟩ | ⟨hn, hd⟩
        · refine Or.inl ⟨r :: before, q, after, rfl, ?_, hq, ha⟩
          intro s hs
          rcases List.mem_cons.mp hs with rfl | hs
          · exact hr
          · exact hb s hs
        · refine Or.inr ⟨?_, hd⟩
          intro s hs
          rcases List.mem_cons.mp hs with rfl | hs
          · exact hr
          · exact hn s hs
  · rintro (⟨before, r, after, rfl, hb, hr, rfl⟩ | ⟨hn, rfl⟩)
    · rw [evaluate_append_of_no_match hb, evaluate_cons_of_matches hr]
    · exact evaluate_of_no_match hn

/-- Every packet gets a decision. -/
theorem firstMatch_total (default : Action) (rules : List Rule) (p : Packet) :
    ∃ a, FirstMatch default rules p a :=
  ⟨_, evaluate_eq_iff.mp rfl⟩

/-- No packet gets two decisions. -/
theorem firstMatch_deterministic {b : Action} (ha : FirstMatch default rules p a)
    (hb : FirstMatch default rules p b) : a = b :=
  (evaluate_eq_iff.mpr ha).symm.trans (evaluate_eq_iff.mpr hb)

end

end ConfigGuard
