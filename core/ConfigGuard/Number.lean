/-!
# Numbers in text

Reads decimal and hexadecimal numbers. What the readers accept is proved: `parseDecimal_eq_some`
says that a decimal number is read exactly if it is written as usual, which leaves out signs, spaces and
leading zeros (some tools read `010` as octal).
-/

namespace ConfigGuard

/-- The number with these digits, the first one being the most significant. -/
def valueOf (base : Nat) (digits : List Nat) : Nat := digits.foldl (fun n d => n * base + d) 0

theorem valueOf_append_singleton (base : Nat) (ds : List Nat) (d : Nat) :
    valueOf base (ds ++ [d]) = base * valueOf base ds + d := by
  simp [valueOf, Nat.mul_comm]

theorem valueOf_lt {base : Nat} {ds : List Nat} (h : ∀ d ∈ ds, d < base) :
    valueOf base ds < base ^ ds.length := by
  obtain ⟨rs, rfl⟩ : ∃ rs : List Nat, ds = rs.reverse := ⟨ds.reverse, by simp⟩
  induction rs with
  | nil => simp [valueOf]
  | cons d rs ih =>
    rw [List.reverse_cons] at h ⊢
    have h1 := ih fun x hx => h x (by simp_all)
    have h2 : d < base := h d (by simp)
    rw [valueOf_append_singleton, List.length_append, List.length_singleton, Nat.pow_succ,
      Nat.mul_comm _ base]
    have := Nat.mul_le_mul_left base h1
    rw [Nat.mul_succ] at this
    omega

/-- The usual digits of a number: they have its value, and only the number zero begins with a zero. -/
theorem exists_digits {b : Nat} (hb : 1 < b) (n : Nat) :
    ∃ ds : List Nat, (∀ d ∈ ds, d < b) ∧ Nat.toDigits b n = ds.map Nat.digitChar ∧
      valueOf b ds = n ∧ ds ≠ [] ∧ (ds.head? = some 0 → ds = [0]) := by
  induction n using Nat.strongRecOn with
  | ind n ih =>
    by_cases h : n < b
    · refine ⟨[n], by simpa using h, by simp [Nat.toDigits_of_lt_base h], by simp [valueOf], by simp, ?_⟩
      simp
    · have hn : 0 < n / b := Nat.div_pos (by omega) (by omega)
      obtain ⟨ds, h1, h2, h3, h4, h5⟩ := ih (n / b) (Nat.div_lt_self (by omega) hb)
      refine ⟨ds ++ [n % b], ?_, ?_, ?_, by simp, ?_⟩
      · intro d hd
        rcases List.mem_append.mp hd with hd | hd
        · exact h1 d hd
        · simp only [List.mem_singleton] at hd
          exact hd ▸ Nat.mod_lt n (by omega)
      · rw [Nat.toDigits_of_base_le hb (by omega), h2, List.map_append]
        rfl
      · rw [valueOf_append_singleton, h3, Nat.div_add_mod]
      · intro h0
        have : ds = [0] := h5 (by cases ds <;> simp_all)
        subst this
        simp only [valueOf, List.foldl] at h3
        omega

/-- Digits are the usual ones of their value, apart from leading zeros. -/
theorem map_digitChar {b : Nat} (hb : 1 < b) (ds : List Nat) (hd : ∀ d ∈ ds, d < b) (hne : ds ≠ []) :
    ∃ zeros, ds.map Nat.digitChar =
        List.replicate zeros '0' ++ Nat.toDigits b (valueOf b ds) ∧
      ((ds.head? = some 0 → ds = [0]) → zeros = 0) := by
  -- From the last digit to the first, which is the order in which numbers grow.
  obtain ⟨rs, rfl⟩ : ∃ rs : List Nat, ds = rs.reverse := ⟨ds.reverse, by simp⟩
  induction rs with
  | nil => simp at hne
  | cons d rs ih =>
    simp only [List.reverse_cons] at hd ⊢
    have hdb : d < b := hd d (by simp)
    by_cases hr : rs = []
    · subst hr
      exact ⟨0, by simp [valueOf, Nat.toDigits_of_lt_base hdb], fun _ => rfl⟩
    · obtain ⟨zeros, h1, h2⟩ := ih (fun x hx => hd x (by simp_all)) (by simpa using hr)
      have hhead : (rs.reverse ++ [d]).head? = rs.reverse.head? := by
        have : rs.reverse ≠ [] := by simpa using hr
        cases hrs : rs.reverse <;> simp_all
      rw [valueOf_append_singleton, List.map_append, h1]
      by_cases hv : valueOf b rs.reverse = 0
      · refine ⟨zeros + 1, ?_, ?_⟩
        · rw [hv, Nat.mul_zero, Nat.zero_add, Nat.toDigits_zero, Nat.toDigits_of_lt_base hdb,
            List.replicate_succ']
          rfl
        · -- Digits with the value zero begin with a zero.
          intro h
          rw [hhead] at h
          exfalso
          have hz : rs.reverse.head? = some 0 := by
            cases hc : rs.reverse with
            | nil => simp_all
            | cons x xs =>
              have hz := h2
              rw [hc] at h1 hz
              by_cases hx : x = 0
              · simp [hx]
              · have := hz (by simp [hx])
                subst this
                rw [← hc, hv, Nat.toDigits_zero, hc] at h1
                simp only [List.map_cons, List.replicate_zero, List.nil_append, List.cons.injEq,
                  Nat.digitChar_eq_zero] at h1
                exact absurd h1.1 hx
          have hl := congrArg List.length (h hz)
          simp only [List.length_append, List.length_reverse, List.length_cons, List.length_nil] at hl
          exact hr (List.length_eq_zero_iff.mp (by omega))
      · refine ⟨zeros, ?_, ?_⟩
        · rw [← Nat.toDigits_append_toDigits hb (by omega) hdb, Nat.toDigits_of_lt_base hdb,
            List.append_assoc]
          rfl
        · intro h
          apply h2
          intro hz
          have hl := congrArg List.length (h (hhead ▸ hz))
          simp only [List.length_append, List.length_reverse, List.length_cons, List.length_nil] at hl
          exact absurd (List.length_eq_zero_iff.mp (by omega)) hr

/-- What a digit or a letter from `a` on stands for. Other characters give any number. -/
private def candidate (c : Char) : Nat := if c.toNat < 97 then c.toNat - 48 else c.toNat - 87

/-- The digit that a character stands for. -/
def digitOf (base : Nat) (c : Char) : Option Nat :=
  if candidate c < base ∧ c = (candidate c).digitChar then some (candidate c) else none

theorem digitOf_eq_some {base : Nat} (hb : base ≤ 16) {c : Char} {d : Nat} :
    digitOf base c = some d ↔ d < base ∧ c = d.digitChar := by
  have key : ∀ d < 16, candidate d.digitChar = d := by decide
  rw [digitOf, Option.ite_none_right_eq_some, Option.some.injEq]
  constructor
  · rintro ⟨h, rfl⟩
    exact h
  · rintro ⟨hd, rfl⟩
    simp [key d (by omega), hd]

theorem mapM_digitOf {base : Nat} (hb : base ≤ 16) {cs : List Char} {ds : List Nat} :
    cs.mapM (digitOf base) = some ds ↔ (∀ d ∈ ds, d < base) ∧ cs = ds.map Nat.digitChar := by
  induction cs generalizing ds with
  | nil => cases ds <;> simp
  | cons c cs ih =>
    rw [List.mapM_cons]
    simp only [Option.bind_eq_bind, Option.bind_eq_some_iff, Option.pure_def, Option.some.injEq,
      digitOf_eq_some hb, ih]
    constructor
    · rintro ⟨d, ⟨hd, rfl⟩, ds, ⟨hds, rfl⟩, rfl⟩
      simp_all
    · rintro ⟨hd, h⟩
      cases ds with
      | nil => simp at h
      | cons d ds =>
        simp only [List.map_cons, List.cons.injEq] at h
        exact ⟨d, ⟨hd d (by simp), h.1⟩, ds, ⟨fun x hx => hd x (by simp [hx]), h.2⟩, rfl⟩

/-- A decimal number of at most `maxDigits` digits without a leading zero. -/
def decimalOf (maxDigits : Nat) (cs : List Char) : Option Nat :=
  if cs.length ≤ maxDigits then
    match cs.mapM (digitOf 10) with
    | some [] => none
    | some (0 :: _ :: _) => none
    | some digits => some (valueOf 10 digits)
    | none => none
  else none

theorem decimalOf_eq_some {maxDigits n : Nat} {cs : List Char} :
    decimalOf maxDigits cs = some n ↔ cs = Nat.toDigits 10 n ∧ cs.length ≤ maxDigits := by
  unfold decimalOf
  split
  · rename_i hl
    simp only [hl, and_true]
    constructor
    · intro h
      split at h
      · contradiction
      · contradiction
      · rename_i ds hne h0 hm
        obtain ⟨hd, rfl⟩ := (mapM_digitOf (by omega)).mp hm
        obtain ⟨zeros, h1, h2⟩ := map_digitChar (by omega) ds hd (by rintro rfl; exact hne rfl)
        have hz := h2 (by
          intro hh
          match ds, hh, h0 with
          | [0], _, _ => rfl
          | 0 :: x :: xs, _, h0 => exact absurd rfl (h0 x xs))
        subst hz
        simpa [Option.some.inj h] using h1
      · contradiction
    · intro h
      obtain ⟨ds, h1, h2, h3, h4, h5⟩ := exists_digits (b := 10) (by omega) n
      have hm : cs.mapM (digitOf 10) = some ds := (mapM_digitOf (by omega)).mpr ⟨h1, h.trans h2⟩
      rw [hm]
      split
      · simp_all
      · rename_i heq
        have := Option.some.inj heq
        subst this
        simpa using h5 rfl
      · rename_i heq
        rw [← h3, Option.some.inj heq]
      · contradiction
  · rename_i hl
    simp [hl]

/-- Reads a decimal number of at most `maxDigits` digits. -/
def parseDecimal (maxDigits : Nat) (s : String) : Option Nat := decimalOf maxDigits s.toList

/-- A number is read exactly if the text is the one that Lean, like everyone else, prints for it. -/
theorem parseDecimal_eq_some {maxDigits n : Nat} {s : String} :
    parseDecimal maxDigits s = some n ↔ s = n.repr ∧ s.length ≤ maxDigits := by
  rw [parseDecimal, decimalOf_eq_some, ← Nat.toList_repr, String.toList_inj, String.length_toList]

end ConfigGuard
