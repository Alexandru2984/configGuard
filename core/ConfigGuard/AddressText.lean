import ConfigGuard.Address

/-!
# Addresses are read as written

Defines how addresses can be written, without mentioning the readers, and proves that the readers accept
exactly these texts and give the address that was written. `Address.parse_render` adds that addresses in
reports and documents read back as the same address.
-/

namespace ConfigGuard

/-! ## IPv4 -/

namespace IPv4

private theorem toList_render (n : Nat) : (render n).toList =
    ['.'].intercalate [Nat.toDigits 10 (n / 2 ^ 24 % 256), Nat.toDigits 10 (n / 2 ^ 16 % 256),
      Nat.toDigits 10 (n / 2 ^ 8 % 256), Nat.toDigits 10 (n % 256)] := by
  simp [render, List.intercalate, List.intersperse, toString]

/-- Digits are neither dots nor any of the other separators. -/
private theorem digit_ne {base : Nat} (hb : base ≤ 16) {n : Nat} (h1 : 1 < base) {c : Char}
    (hc : c ∈ Nat.toDigits base n) : ∃ d < 16, c = d.digitChar := by
  obtain ⟨ds, hd, h, -⟩ := exists_digits h1 n
  rw [h, List.mem_map] at hc
  obtain ⟨d, hm, rfl⟩ := hc
  exact ⟨d, by have := hd d hm; omega, rfl⟩

private theorem digitChar_ne : ∀ d < 16,
    d.digitChar ≠ '.' ∧ d.digitChar ≠ ':' ∧ d.digitChar ≠ '-' ∧ d.digitChar ≠ '/' := by decide

theorem ofChars_eq_some {cs : List Char} {n : Nat} :
    ofChars cs = some n ↔ n < 2 ^ 32 ∧ cs = (render n).toList := by
  constructor
  · intro h
    unfold ofChars at h
    split at h
    · rename_i a b c d hm
      split at h
      · rename_i hlt
        have hn := Option.some.inj h
        have ha : n / 2 ^ 24 % 256 = a := by omega
        have hb : n / 2 ^ 16 % 256 = b := by omega
        have hc : n / 2 ^ 8 % 256 = c := by omega
        have hd : n % 256 = d := by omega
        refine ⟨by omega, ?_⟩
        rw [toList_render, ha, hb, hc, hd]
        obtain ⟨w, x, y, z, hs⟩ : ∃ w x y z, cs.splitOn '.' = [w, x, y, z] := by
          have := congrArg List.length hm
          match cs.splitOn '.', this with
          | [w, x, y, z], _ => exact ⟨w, x, y, z, rfl⟩
        rw [hs] at hm
        simp only [List.map_cons, List.map_nil, List.cons.injEq, decimalOf_eq_some, and_true] at hm
        rw [← hm.1.1, ← hm.2.1.1, ← hm.2.2.1.1, ← hm.2.2.2.1, ← hs, List.intercalate_splitOn]
      · contradiction
    · contradiction
  · rintro ⟨hn, rfl⟩
    have hdot (k : Nat) : '.' ∉ Nat.toDigits 10 k := fun h => by
      obtain ⟨d, hd, h⟩ := digit_ne (by omega) (by omega) h
      exact (digitChar_ne d hd).1 h.symm
    have hread (k : Nat) : decimalOf 3 (Nat.toDigits 10 (k % 256)) = some (k % 256) :=
      decimalOf_eq_some.mpr ⟨rfl, (Nat.length_toDigits_le_iff (by omega) (by omega)).mpr (by omega)⟩
    rw [ofChars, toList_render, List.splitOn_intercalate _ (by simp [hdot]) (by simp)]
    simp only [List.map_cons, List.map_nil, hread]
    rw [ite_eq_left (by omega)]
    congr 1
    omega

/-- An IPv4 address is read exactly if the text is its usual notation. -/
theorem parse_eq_some {s : String} {n : Nat} : parse s = some n ↔ n < 2 ^ 32 ∧ s = render n := by
  rw [parse, ofChars_eq_some, String.toList_inj]

end IPv4

/-! ## IPv6 -/

namespace IPv6

/-- A group of 16 bits: up to four hexadecimal digits in either case, with leading zeros or not. -/
def Group (t : List Char) (g : Nat) : Prop :=
  t.length ≤ 4 ∧ ∃ zeros, t.map Char.toLower = List.replicate zeros '0' ++ Nat.toDigits 16 g

/-- Groups between colons. At the end of an address, the last two may be written as IPv4. -/
inductive Groups (atEnd : Bool) : List Char → List Nat → Prop
  | one {t g} : Group t g → Groups atEnd t [g]
  | ipv4 {a} : atEnd = true → a < 2 ^ 32 →
      Groups atEnd (IPv4.render a).toList [a / 65536, a % 65536]
  | more {t g u gs} : Group t g → Groups atEnd u gs → Groups atEnd (t ++ ':' :: u) (g :: gs)

/-- What is on one side of `::`, which can be nothing. -/
def Side (atEnd : Bool) (t : List Char) (gs : List Nat) : Prop :=
  (t = [] ∧ gs = []) ∨ Groups atEnd t gs

/--
The notations of an IPv6 address (RFC 4291, section 2.2): eight groups, of which one or more zeros in a
row can be left out once.
-/
inductive Written : List Char → Nat → Prop
  | full {t gs} : Groups true t gs → gs.length = 8 → Written t (valueOf 65536 gs)
  | short {t before u after} (zeros : Nat) : Side false t before → Side true u after → 0 < zeros →
      before.length + zeros + after.length = 8 →
      Written (t ++ ':' :: ':' :: u) (valueOf 65536 (before ++ List.replicate zeros 0 ++ after))

private theorem valueOf_replicate_zero (b zeros : Nat) (ds : List Nat) :
    valueOf b (List.replicate zeros 0 ++ ds) = valueOf b ds := by
  induction zeros with
  | zero => rfl
  | succ n ih => simpa [valueOf, List.replicate_succ] using ih

private theorem groupOf_eq_some {t : List Char} {g : Nat} : groupOf t = some g ↔ Group t g := by
  unfold groupOf Group
  split
  · rename_i hl
    simp only [hl, true_and]
    constructor
    · intro h
      split at h
      · contradiction
      · contradiction
      · rename_i ds hne hm
        obtain ⟨hd, ht⟩ := (mapM_digitOf (by omega)).mp hm
        obtain ⟨zeros, h1, -⟩ := map_digitChar (by omega) ds hd (by rintro rfl; exact hne rfl)
        exact ⟨zeros, by rw [ht, h1, Option.some.inj h]⟩
    · rintro ⟨zeros, h⟩
      obtain ⟨ds, h1, h2, h3, h4, -⟩ := exists_digits (b := 16) (by omega) g
      have hm : (t.map Char.toLower).mapM (digitOf 16) = some (List.replicate zeros 0 ++ ds) := by
        refine (mapM_digitOf (by omega)).mpr ⟨?_, by rw [h, h2]; simp⟩
        intro d hd
        rcases List.mem_append.mp hd with hd | hd
        · have := List.eq_of_mem_replicate hd
          omega
        · exact h1 d hd
      rw [hm]
      split
      · simp_all
      · contradiction
      · rename_i heq
        rw [← Option.some.inj heq, valueOf_replicate_zero, h3]
  · rename_i hl
    simp [hl]

/-- Which characters occur in groups. -/
private def Plain (c : Char) : Prop := c = '.' ∨ ∃ d < 16, c.toLower = d.digitChar

private theorem Plain.ne {c : Char} (h : Plain c) : c ≠ ':' ∧ c ≠ '-' ∧ c ≠ '/' := by
  rcases h with rfl | ⟨d, hd, h⟩
  · decide
  · have hne := IPv4.digitChar_ne d hd
    refine ⟨?_, ?_, ?_⟩ <;> rintro rfl
    · exact hne.2.1 h.symm
    · exact hne.2.2.1 h.symm
    · exact hne.2.2.2 h.symm

private theorem Group.digit {t : List Char} {g : Nat} (h : Group t g) {c : Char} (hc : c ∈ t) :
    ∃ d < 16, c.toLower = d.digitChar := by
  obtain ⟨-, zeros, h⟩ := h
  have hm : c.toLower ∈ t.map Char.toLower := List.mem_map_of_mem hc
  rw [h, List.mem_append] at hm
  rcases hm with hm | hm
  · exact ⟨0, by omega, List.eq_of_mem_replicate hm⟩
  · exact IPv4.digit_ne (by omega) (by omega) hm

private theorem Group.no_dot {t : List Char} {g : Nat} (h : Group t g) : '.' ∉ t := fun hc => by
  obtain ⟨d, hd, h⟩ := h.digit hc
  exact (IPv4.digitChar_ne d hd).1 h.symm

private theorem Group.no_colon {t : List Char} {g : Nat} (h : Group t g) : ':' ∉ t :=
  fun hc => (Plain.ne (.inr (h.digit hc))).1 rfl

private theorem Group.ne_nil {t : List Char} {g : Nat} (h : Group t g) : t ≠ [] := by
  rintro rfl
  obtain ⟨-, zeros, h⟩ := h
  simp at h

private theorem render_plain {a : Nat} {c : Char} (hc : c ∈ (IPv4.render a).toList) : Plain c := by
  have hlow : ∀ d < 16, d.digitChar.toLower = d.digitChar := by decide
  have hd {n : Nat} (h : c ∈ Nat.toDigits 10 n) : Plain c := by
    obtain ⟨d, hd, rfl⟩ := IPv4.digit_ne (by omega) (by omega) h
    exact .inr ⟨d, hd, hlow d hd⟩
  rw [IPv4.toList_render] at hc
  simp only [List.intercalate, List.intersperse, List.flatten_cons, List.flatten_nil, List.mem_append,
    List.mem_singleton, List.not_mem_nil, or_false] at hc
  rcases hc with h | h | h | h | h | h | h
  all_goals first
    | exact hd h
    | exact .inl h

private theorem dot_mem_render (a : Nat) : '.' ∈ (IPv4.render a).toList := by
  rw [IPv4.toList_render]
  simp [List.intercalate, List.intersperse]

/-- Groups do not begin with a colon. -/
private theorem Groups.head {e : Bool} {t : List Char} {gs : List Nat} (h : Groups e t gs) :
    ∃ c rest, t = c :: rest ∧ c ≠ ':' := by
  have aux {t : List Char} (hne : t ≠ []) (hc : ':' ∉ t) : ∃ c rest, t = c :: rest ∧ c ≠ ':' := by
    cases t with
    | nil => exact absurd rfl hne
    | cons c rest => exact ⟨c, rest, rfl, fun h => hc (by simp [h])⟩
  cases h with
  | one h => exact aux h.ne_nil h.no_colon
  | ipv4 _ _ =>
    exact aux (List.ne_nil_of_mem (dot_mem_render _)) fun h => (render_plain h).ne.1 rfl
  | more h _ =>
    obtain ⟨c, rest, rfl, hc⟩ := aux h.ne_nil h.no_colon
    exact ⟨c, _, rfl, hc⟩

private theorem groupsOf_sound {e : Bool} {parts : List (List Char)} {gs : List Nat}
    (h : groupsOf e parts = some gs) : Groups e ([':'].intercalate parts) gs := by
  induction parts generalizing gs with
  | nil => simp [groupsOf] at h
  | cons part parts ih =>
    cases parts with
    | nil =>
      rw [List.intercalate_singleton]
      unfold groupsOf at h
      split at h
      · rename_i he
        obtain ⟨a, ha, rfl⟩ := Option.map_eq_some_iff.mp h
        obtain ⟨hlt, rfl⟩ := IPv4.ofChars_eq_some.mp ha
        exact .ipv4 he.1 hlt
      · obtain ⟨g, hg, rfl⟩ := Option.map_eq_some_iff.mp h
        exact .one (groupOf_eq_some.mp hg)
    | cons next rest =>
      unfold groupsOf at h
      split at h
      · rename_i g gs hg hgs
        rw [← Option.some.inj h, List.intercalate_cons_cons]
        simpa using Groups.more (groupOf_eq_some.mp hg) (ih hgs)
      · contradiction

private theorem groupsOf_complete {e : Bool} {t : List Char} {gs : List Nat} (h : Groups e t gs) :
    groupsOf e (t.splitOn ':') = some gs := by
  induction h with
  | one h =>
    rw [List.splitOn_eq_singleton h.no_colon, groupsOf, ite_eq_right (fun hd => h.no_dot hd.2),
      groupOf_eq_some.mpr h]
    rfl
  | ipv4 he ha =>
    rw [List.splitOn_eq_singleton fun hc => (render_plain hc).ne.1 rfl, groupsOf,
      ite_eq_left ⟨he, dot_mem_render _⟩, IPv4.ofChars_eq_some.mpr ⟨ha, rfl⟩]
    rfl
  | @more t g u gs h _ ih =>
    rw [List.splitOn_append_cons_self_of_not_mem h.no_colon]
    cases hs : u.splitOn ':' with
    | nil => exact absurd hs (List.splitOn_ne_nil _ _)
    | cons next rest => rw [groupsOf, groupOf_eq_some.mpr h, ← hs, ih]

private theorem sideOf_eq_some {e : Bool} {t : List Char} {gs : List Nat} :
    sideOf e t = some gs ↔ Side e t gs := by
  unfold sideOf Side
  split
  · rename_i ht
    subst ht
    constructor
    · intro h
      exact .inl ⟨rfl, (Option.some.inj h).symm⟩
    · rintro (⟨-, rfl⟩ | h)
      · rfl
      · obtain ⟨c, rest, h, -⟩ := h.head
        contradiction
  · rename_i ht
    constructor
    · intro h
      have := groupsOf_sound h
      rw [List.intercalate_splitOn] at this
      exact .inr this
    · rintro (⟨rfl, -⟩ | h)
      · exact absurd rfl ht
      · exact groupsOf_complete h

private theorem cut_eq_some {cs before after : List Char} (h : cut cs = some (before, after)) :
    cs = before ++ ':' :: ':' :: after := by
  induction cs generalizing before with
  | nil => simp [cut] at h
  | cons c cs ih =>
    unfold cut at h
    split at h
    · rename_i hc
      obtain ⟨rfl, hc⟩ := hc
      cases cs with
      | nil => simp at hc
      | cons x xs => simp_all
    · obtain ⟨⟨b, a⟩, hb, h⟩ := Option.map_eq_some_iff.mp h
      simp only [Prod.mk.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      rw [ih hb]
      rfl

/-- The first `::` is never inside of groups. -/
private theorem Groups.cut {e : Bool} {t : List Char} {gs : List Nat} (h : Groups e t gs)
    (v : List Char) :
    IPv6.cut (t ++ v) = (IPv6.cut v).map fun (before, after) => (t ++ before, after) := by
  have aux {t : List Char} (hc : ':' ∉ t) (v : List Char) :
      IPv6.cut (t ++ v) = (IPv6.cut v).map fun (before, after) => (t ++ before, after) := by
    induction t with
    | nil => simp
    | cons c t ih =>
      simp only [List.mem_cons, not_or] at hc
      rw [List.cons_append, IPv6.cut, ite_eq_right fun h => hc.1 h.1.symm, ih hc.2, Option.map_map]
      rfl
  induction h with
  | one h => exact aux h.no_colon v
  | ipv4 _ _ => exact aux (fun hc => (render_plain hc).ne.1 rfl) v
  | more h hu ih =>
    obtain ⟨c, rest, rfl, hc⟩ := hu.head
    rw [List.append_assoc, aux h.no_colon, List.cons_append, IPv6.cut, ite_eq_right, ih]
    · simp only [Option.map_map]
      congr 1
      funext x
      simp
    · simpa using hc

private theorem read_eq_some {cs : List Char} {n : Nat} : ofChars.read cs = some n ↔ Written cs n := by
  constructor
  · intro h
    unfold ofChars.read at h
    split at h
    · split at h
      · rename_i gs hgs
        split at h
        · rename_i hl
          have := groupsOf_sound hgs
          rw [List.intercalate_splitOn] at this
          exact Option.some.inj h ▸ .full this hl
        · contradiction
      · contradiction
    · rename_i t u hc
      split at h
      · rename_i before after hb ha
        split at h
        · rw [cut_eq_some hc, ← Option.some.inj h]
          exact .short _ (sideOf_eq_some.mp hb) (sideOf_eq_some.mp ha) (by omega) (by omega)
        · contradiction
      · contradiction
  · intro h
    cases h with
    | full h hl =>
      have hc := h.cut []
      rw [List.append_nil] at hc
      rw [ofChars.read, hc]
      simp [IPv6.cut, groupsOf_complete h, hl]
    | @short t before u after zeros ht hu h0 hl =>
      have hc : IPv6.cut (t ++ ':' :: ':' :: u) = some (t, u) := by
        rcases ht with ⟨rfl, -⟩ | ht
        · simp [IPv6.cut]
        · rw [ht.cut]
          simp [IPv6.cut]
      rw [ofChars.read, hc]
      simp only [sideOf_eq_some.mpr ht, sideOf_eq_some.mpr hu]
      rw [ite_eq_left (by omega), show 8 - before.length - after.length = zeros by omega]

private theorem length_render_le (a : Nat) : (IPv4.render a).toList.length ≤ 15 := by
  have h (k : Nat) : (Nat.toDigits 10 (k % 256)).length ≤ 3 :=
    (Nat.length_toDigits_le_iff (by omega) (by omega)).mpr (by omega)
  have h1 := h (a / 2 ^ 24)
  have h2 := h (a / 2 ^ 16)
  have h3 := h (a / 2 ^ 8)
  have h4 := h a
  rw [IPv4.toList_render]
  simp only [List.intercalate, List.intersperse, List.flatten_cons, List.flatten_nil, List.length_append,
    List.length_singleton, List.length_nil]
  omega

/-- A group takes up to four digits and a colon, and an IPv4 address six characters more than two groups. -/
private theorem Groups.length_lt {e : Bool} {t : List Char} {gs : List Nat} (h : Groups e t gs) :
    t.length < 5 * gs.length + if e then 6 else 0 := by
  induction h with
  | one h =>
    have := h.1
    simp only [List.length_singleton]
    omega
  | @ipv4 a he _ =>
    have := length_render_le a
    simp only [he, ite_true, List.length_cons, List.length_nil]
    omega
  | more h _ ih =>
    have := h.1
    simp only [List.length_append, List.length_cons]
    omega

private theorem Side.length_le {e : Bool} {t : List Char} {gs : List Nat} (h : Side e t gs) :
    t.length ≤ 5 * gs.length + if e then 6 else 0 := by
  rcases h with ⟨rfl, -⟩ | h
  · simp
  · exact Nat.le_of_lt h.length_lt

/-- The limit of the reader leaves out no notation. -/
theorem Written.length_le {t : List Char} {n : Nat} (h : Written t n) : t.length ≤ maxLength := by
  unfold maxLength
  cases h with
  | full h hl =>
    have := h.length_lt
    simp only [hl, ite_true] at this
    omega
  | short _ ht hu _ hl =>
    have h1 := ht.length_le
    have h2 := hu.length_le
    simp only [ite_true, Bool.false_eq_true, ite_false] at h1 h2
    simp only [List.length_append, List.length_cons]
    omega

theorem ofChars_eq_some {cs : List Char} {n : Nat} : ofChars cs = some n ↔ Written cs n := by
  rw [ofChars, Option.ite_none_right_eq_some, read_eq_some]
  exact ⟨And.right, fun h => ⟨h.length_le, h⟩⟩

/-- An IPv6 address is read exactly if the text is one of its notations. -/
theorem parse_eq_some {s : String} {n : Nat} : parse s = some n ↔ Written s.toList n :=
  ofChars_eq_some

private theorem Group.lt {t : List Char} {g : Nat} (h : Group t g) : g < 65536 := by
  obtain ⟨hl, zeros, h⟩ := h
  have := congrArg List.length h
  simp only [List.length_map, List.length_append, List.length_replicate] at this
  exact (Nat.length_toDigits_le_iff (b := 16) (k := 4) (by omega) (by omega)).mp (by omega)

private theorem Groups.lt {e : Bool} {t : List Char} {gs : List Nat} (h : Groups e t gs) :
    ∀ g ∈ gs, g < 65536 := by
  induction h with
  | one h => simpa using h.lt
  | ipv4 _ ha =>
    simp only [List.mem_cons, List.not_mem_nil, or_false, forall_eq_or_imp, forall_eq]
    omega
  | more h _ ih => simpa using ⟨h.lt, ih⟩

private theorem Side.lt {e : Bool} {t : List Char} {gs : List Nat} (h : Side e t gs) :
    ∀ g ∈ gs, g < 65536 := by
  rcases h with ⟨-, rfl⟩ | h
  · simp
  · exact h.lt

theorem Written.lt {t : List Char} {n : Nat} (h : Written t n) : n < 2 ^ 128 := by
  have bound {gs : List Nat} (hg : ∀ g ∈ gs, g < 65536) (hl : gs.length = 8) :
      valueOf 65536 gs < 2 ^ 128 := by
    have := valueOf_lt hg
    rw [hl] at this
    exact this
  cases h with
  | full h hl => exact bound h.lt hl
  | short zeros ht hu _ hl =>
    refine bound ?_ (by simp; omega)
    intro g hg
    simp only [List.mem_append] at hg
    rcases hg with (hg | hg) | hg
    · exact ht.lt g hg
    · have := List.eq_of_mem_replicate hg
      omega
    · exact hu.lt g hg

private theorem Written.plain {t : List Char} {n : Nat} (h : Written t n) :
    ∀ c ∈ t, c = ':' ∨ Plain c := by
  have groups {e : Bool} {t : List Char} {gs : List Nat} (h : Groups e t gs) :
      ∀ c ∈ t, c = ':' ∨ Plain c := by
    induction h with
    | one h => exact fun c hc => .inr (.inr (h.digit hc))
    | ipv4 _ _ => exact fun c hc => .inr (render_plain hc)
    | more h _ ih =>
      intro c hc
      simp only [List.mem_append, List.mem_cons] at hc
      rcases hc with hc | rfl | hc
      · exact .inr (.inr (h.digit hc))
      · exact .inl rfl
      · exact ih c hc
  have side {e : Bool} {t : List Char} {gs : List Nat} (h : Side e t gs) :
      ∀ c ∈ t, c = ':' ∨ Plain c := by
    rcases h with ⟨rfl, -⟩ | h
    · simp
    · exact groups h
  cases h with
  | full h _ => exact groups h
  | short _ ht hu _ _ =>
    intro c hc
    simp only [List.mem_append, List.mem_cons] at hc
    rcases hc with hc | rfl | rfl | hc
    · exact side ht c hc
    · exact .inl rfl
    · exact .inl rfl
    · exact side hu c hc

private theorem Written.colon {t : List Char} {n : Nat} (h : Written t n) : ':' ∈ t := by
  cases h with
  | full h hl =>
    cases h with
    | one _ => simp at hl
    | ipv4 _ _ => simp at hl
    | more _ _ => simp
  | short _ _ _ _ _ => simp

/-! ### Printing -/

private theorem group_toDigits {g : Nat} (h : g < 65536) : Group (Nat.toDigits 16 g) g := by
  have hlow : ∀ d < 16, d.digitChar.toLower = d.digitChar := by decide
  refine ⟨(Nat.length_toDigits_le_iff (by omega) (by omega)).mpr h, 0, ?_⟩
  obtain ⟨ds, hd, h, -⟩ := exists_digits (b := 16) (by omega) g
  rw [h, List.map_map]
  simpa using fun d hm => hlow d (hd d hm)

private theorem groups_text (e : Bool) {gs : List Nat} (h : ∀ g ∈ gs, g < 65536) (hne : gs ≠ []) :
    Groups e (render.text gs).toList gs := by
  induction gs with
  | nil => exact absurd rfl hne
  | cons g gs ih =>
    have hg : Group (Nat.toDigits 16 g) g := group_toDigits (h g (by simp))
    cases gs with
    | nil => simpa [render.text] using Groups.one (atEnd := e) hg
    | cons g' gs =>
      have := Groups.more hg (ih (fun x hx => h x (by simp [hx])) (by simp))
      simpa [render.text, String.intercalate_cons_cons] using this

private theorem side_text (e : Bool) {gs : List Nat} (h : ∀ g ∈ gs, g < 65536) :
    Side e (render.text gs).toList gs := by
  by_cases hne : gs = []
  · subst hne
    exact .inl ⟨by simp [render.text], rfl⟩
  · exact .inr (groups_text e h hne)

private theorem eq_leadingZeros (gs : List Nat) :
    gs = List.replicate (leadingZeros gs) 0 ++ gs.drop (leadingZeros gs) := by
  induction gs with
  | nil => rfl
  | cons g gs ih =>
    by_cases h : g = 0
    · subst h
      simpa [leadingZeros, List.replicate_succ] using ih
    · simp [leadingZeros, h]

private theorem groups_lt (n : Nat) : ∀ g ∈ groups n, g < 65536 := by
  intro g hg
  simp only [groups, List.mem_map] at hg
  obtain ⟨i, -, rfl⟩ := hg
  exact Nat.mod_lt _ (by omega)

private theorem valueOf_groups {n : Nat} (h : n < 2 ^ 128) : valueOf 65536 (groups n) = n := by
  simp only [groups, List.range, List.range.loop, List.map, valueOf, List.foldl]
  omega

/-- The recommended notation is one of the notations. -/
theorem written_render {n : Nat} (h : n < 2 ^ 128) : Written (render n).toList n := by
  have hv := valueOf_groups h
  have hlt := groups_lt n
  have hl : (groups n).length = 8 := by simp [groups]
  unfold render
  simp only
  split
  · have := Written.full (groups_text true hlt (List.ne_nil_of_length_pos (by omega))) hl
    rwa [hv] at this
  · rename_i hz
    generalize (List.range 8).foldl _ 0 = i at hz ⊢
    -- Whatever the longest run is, the groups are what is before it, zeros, and what is behind it.
    have hs : groups n = (groups n).take i ++ List.replicate (leadingZeros ((groups n).drop i)) 0 ++
        (groups n).drop (i + leadingZeros ((groups n).drop i)) := by
      rw [← List.drop_drop, List.append_assoc, ← eq_leadingZeros, List.take_append_drop]
    have hsl := congrArg List.length hs
    simp only [List.length_append, List.length_replicate, hl] at hsl
    have := Written.short _ (side_text false fun g hg => hlt g (List.mem_of_mem_take hg))
      (side_text true fun g hg => hlt g (List.mem_of_mem_drop hg)) (by omega) hsl.symm
    rw [← hs, hv] at this
    simpa using this

end IPv6

/-! ## Both families -/

namespace Address

/-- The notations of the address at a place. -/
inductive Written : List Char → Nat → Prop
  | ipv4 {a} : a < 2 ^ 32 → Written (IPv4.render a).toList a
  | ipv6 {t a} : IPv6.Written t a → Written t (firstIPv6 + a)

private theorem family_first_add {f : Family} {a : Nat} (h : a < 2 ^ f.bits) :
    family (f.first + a) = f := by
  cases f with
  | ipv4 => exact ite_eq_left (by simpa [Family.first, Family.bits, firstIPv6] using h)
  | ipv6 => exact ite_eq_right (Nat.not_lt.mpr (Nat.le_add_right _ _))

theorem ofChars_eq_some {cs : List Char} {x : Nat} : ofChars cs = some x ↔ Written cs x := by
  unfold ofChars
  constructor
  · intro h
    rcases Option.or_eq_some_iff.mp h with h | ⟨-, h⟩
    · obtain ⟨hlt, rfl⟩ := IPv4.ofChars_eq_some.mp h
      exact .ipv4 hlt
    · obtain ⟨a, ha, rfl⟩ := Option.map_eq_some_iff.mp h
      exact .ipv6 (IPv6.ofChars_eq_some.mp ha)
  · intro h
    cases h with
    | ipv4 h => rw [IPv4.ofChars_eq_some.mpr ⟨h, rfl⟩]; rfl
    | ipv6 h =>
      have : IPv4.ofChars cs = none := by
        cases ha : IPv4.ofChars cs with
        | none => rfl
        | some a =>
          obtain ⟨-, rfl⟩ := IPv4.ofChars_eq_some.mp ha
          exact absurd rfl (IPv6.render_plain h.colon).ne.1
      rw [this, IPv6.ofChars_eq_some.mpr h]
      rfl

/-- An address is read exactly if the text is one of its notations. -/
theorem parse_eq_some {s : String} {x : Nat} : parse s = some x ↔ Written s.toList x :=
  ofChars_eq_some

theorem Written.lt {t : List Char} {x : Nat} (h : Written t x) :
    x - (family x).first < 2 ^ (family x).bits ∧ (family x).first ≤ x := by
  cases h with
  | ipv4 h =>
    have hf : family x = .ipv4 := ite_eq_left h
    rw [hf]
    exact ⟨h, Nat.zero_le _⟩
  | @ipv6 _ a h =>
    have hf : family (firstIPv6 + a) = .ipv6 := by simp [family]
    rw [hf]
    exact ⟨by simpa [Family.first, Family.bits] using h.lt, Nat.le_add_right _ _⟩

private theorem Written.no_separator {t : List Char} {x : Nat} (h : Written t x) :
    '-' ∉ t ∧ '/' ∉ t := by
  have key : ∀ c ∈ t, c = ':' ∨ IPv6.Plain c := by
    cases h with
    | ipv4 _ => exact fun c hc => .inr (IPv6.render_plain hc)
    | ipv6 h => exact h.plain
  constructor <;> intro hc <;> rcases key _ hc with h | h
  · exact absurd h (by decide)
  · exact h.ne.2.1 rfl
  · exact absurd h (by decide)
  · exact h.ne.2.2 rfl

theorem written_render {x : Nat} (h : x ≤ maxAddress) : Written (render x).toList x := by
  unfold render
  split
  · rename_i hx
    exact .ipv4 hx
  · rename_i hx
    have := Written.ipv6 (IPv6.written_render (n := x - firstIPv6) (by
      simp only [maxAddress, firstIPv6] at h ⊢
      omega))
    rwa [Nat.add_sub_cancel' (by omega)] at this

/-- An address that ConfigGuard prints reads back as the same address. -/
theorem parse_render {x : Nat} (h : x ≤ maxAddress) : parse (render x) = some x :=
  parse_eq_some.mpr (written_render h)

/-- A range is read exactly if it consists of two addresses of one family with a dash between them. -/
theorem parseRange_eq_some {s : String} {x y : Nat} : parseRange s = some (x, y) ↔
    family x = family y ∧ ∃ t u, s.toList = t ++ '-' :: u ∧ Written t x ∧ Written u y := by
  unfold parseRange
  constructor
  · intro h
    split at h
    · rename_i a b hm
      split at h
      · rename_i hf
        obtain ⟨rfl, rfl⟩ := Prod.mk.inj (Option.some.inj h)
        refine ⟨hf, ?_⟩
        obtain ⟨t, u, hs⟩ : ∃ t u, s.toList.splitOn '-' = [t, u] := by
          have := congrArg List.length hm
          match s.toList.splitOn '-', this with
          | [t, u], _ => exact ⟨t, u, rfl⟩
        rw [hs] at hm
        simp only [List.map_cons, List.map_nil, List.cons.injEq, ofChars_eq_some, and_true] at hm
        refine ⟨t, u, ?_, hm⟩
        rw [← List.intercalate_splitOn (xs := s.toList) '-', hs]
        simp [List.intercalate_cons_cons]
      · contradiction
    · contradiction
  · rintro ⟨hf, t, u, hs, ht, hu⟩
    rw [hs, List.splitOn_append_cons_self_of_not_mem ht.no_separator.1,
      List.splitOn_eq_singleton hu.no_separator.1]
    simp [ofChars_eq_some.mpr ht, ofChars_eq_some.mpr hu, hf]

end Address

namespace Prefix

private theorem around_eq_some {x len : Nat} (hx : (Address.family x).first ≤ x) {c : Prefix} :
    around x len = some c ↔ c.family = Address.family x ∧ c.family.first + c.addr = x ∧ c.len = len := by
  unfold around
  constructor
  · intro h
    split at h
    · obtain rfl := Option.some.inj h
      exact ⟨rfl, Nat.add_sub_cancel' hx, rfl⟩
    · contradiction
  · rintro ⟨hf, ha, rfl⟩
    rw [dite_eq_left (hf ▸ c.len_le)]
    obtain ⟨f, a, l, hl⟩ := c
    simp only at hf ha ⊢
    subst hf
    simp only [Option.some.injEq, Prefix.mk.injEq, and_true, true_and]
    omega

/--
A prefix is read exactly if the text is an address, or an address, a slash and the length in decimal. The
result has the family, the address and the length that were written. `mem_toInterval_iff_bits` tells which
addresses it stands for.
-/
theorem parse_eq_some {s : String} {c : Prefix} : parse s = some c ↔
    c.addr < 2 ^ c.family.bits ∧ ∃ t, Address.Written t (c.family.first + c.addr) ∧
      ((s.toList = t ∧ c.len = c.family.bits) ∨ s.toList = t ++ '/' :: c.len.repr.toList) := by
  have hdigits (n : Nat) : '/' ∉ n.repr.toList := by
    rw [Nat.toList_repr]
    intro h
    obtain ⟨d, hd, h⟩ := IPv4.digit_ne (by omega) (by omega) h
    exact (IPv4.digitChar_ne d hd).2.2.2 h.symm
  unfold parse
  constructor
  · intro h
    split at h
    · rename_i t hs
      obtain ⟨x, hx, h⟩ := Option.bind_eq_some_iff.mp h
      have hw := Address.ofChars_eq_some.mp hx
      obtain ⟨hf, ha, hl⟩ := (around_eq_some hw.lt.2).mp h
      refine ⟨by rw [hf]; have := hw.lt; rw [hf] at ha; omega, t, ha ▸ hw, .inl ⟨?_, hf ▸ hl⟩⟩
      rw [← List.intercalate_splitOn (xs := s.toList) '/', hs, List.intercalate_singleton]
    · rename_i t l hs
      split at h
      · rename_i x len hx hlen
        have hw := Address.ofChars_eq_some.mp hx
        obtain ⟨hf, ha, hl⟩ := (around_eq_some hw.lt.2).mp h
        refine ⟨by rw [hf]; have := hw.lt; rw [hf] at ha; omega, t, ha ▸ hw, .inr ?_⟩
        rw [← List.intercalate_splitOn (xs := s.toList) '/', hs, hl, Nat.toList_repr,
          ← (decimalOf_eq_some.mp hlen).1]
        simp [List.intercalate_cons_cons]
      · contradiction
    · contradiction
  · rintro ⟨hlt, t, hw, h⟩
    have hf := Address.family_first_add hlt
    have hr := Address.ofChars_eq_some.mpr hw
    rcases h with ⟨h, hl⟩ | h
    · rw [h, List.splitOn_eq_singleton hw.no_separator.2]
      simp only [hr, Option.bind_some]
      exact (around_eq_some hw.lt.2).mpr ⟨hf.symm, rfl, by rw [hf, hl]⟩
    · have hlen : decimalOf 3 c.len.repr.toList = some c.len := by
        refine decimalOf_eq_some.mpr ⟨Nat.toList_repr, ?_⟩
        rw [Nat.toList_repr]
        refine (Nat.length_toDigits_le_iff (by omega) (by omega)).mpr ?_
        have := c.len_le
        cases hc : c.family <;> rw [hc] at this <;> simp only [Family.bits] at this <;> omega
      rw [h, List.splitOn_append_cons_self_of_not_mem hw.no_separator.2,
        List.splitOn_eq_singleton (hdigits _)]
      simp only [hr, hlen]
      exact (around_eq_some hw.lt.2).mpr ⟨hf.symm, rfl, rfl⟩

/-- What is read stays within its family. -/
theorem parse_mem_family {s : String} {c : Prefix} (h : parse s = some c) {x : Nat}
    (hx : x ∈ c.toInterval) : x ∈ c.family.addresses :=
  c.mem_family (parse_eq_some.mp h).1 hx

end Prefix

end ConfigGuard
