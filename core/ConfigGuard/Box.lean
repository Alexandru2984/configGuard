import ConfigGuard.Interval

/-!
# Boxes and regions

A box is a product of intervals and a region is a finite union of boxes. The operations below are
exact: no approximation is introduced, and nothing enumerates addresses or ports.

Boxes are lists of intervals so that every proof is one induction over the dimensions, whatever
their number. Operands of different dimension have no point in common.
-/

namespace ConfigGuard

/-- A product of intervals, one per dimension. -/
abbrev Box := List Interval

/-- A point, one coordinate per dimension. -/
abbrev Point := List Nat

/-- A finite union of boxes. -/
abbrev Region := List Box

namespace Box

/-- A point lies in a box when each coordinate lies in the interval of its dimension. -/
def Mem : Box → Point → Prop
  | [], [] => True
  | i :: b, x :: p => x ∈ i ∧ Mem b p
  | _, _ => False

/-- Whether no dimension is empty. -/
def nonempty (b : Box) : Bool := b.all Interval.nonempty

/-- A point of the box, using the preferred values of each dimension where they fit. -/
def sample (prefs : List (List Nat)) (b : Box) : Point :=
  match b with
  | [] => []
  | i :: b => i.pick (prefs.headD []) :: sample prefs.tail b

theorem sample_mem {b : Box} (h : b.nonempty = true) (prefs : List (List Nat)) :
    Mem b (b.sample prefs) := by
  induction b generalizing prefs with
  | nil => trivial
  | cons i b ih =>
    simp only [nonempty, List.all_cons, Bool.and_eq_true] at h
    exact ⟨Interval.pick_mem h.1 _, ih h.2 _⟩

theorem nonempty_of_mem {b : Box} {p : Point} (h : Mem b p) : b.nonempty = true := by
  induction b generalizing p with
  | nil => rfl
  | cons i b ih =>
    cases p with
    | nil => exact h.elim
    | cons x p =>
      simp only [nonempty, List.all_cons, Bool.and_eq_true]
      exact ⟨Interval.nonempty_of_mem h.1, ih h.2⟩

/-- Intersection, or `none` when the boxes share no point. -/
def inter : Box → Box → Option Box
  | [], [] => some []
  | i :: b, j :: c =>
    if (i.inter j).nonempty then (inter b c).map (i.inter j :: ·) else none
  | _, _ => none

theorem mem_inter {b c : Box} {p : Point} :
    (∃ d, inter b c = some d ∧ Mem d p) ↔ Mem b p ∧ Mem c p := by
  induction b generalizing c p with
  | nil => cases c <;> cases p <;> simp [inter, Mem]
  | cons i b ih =>
    cases c with
    | nil => cases p <;> simp [inter, Mem]
    | cons j c =>
      cases p with
      | nil =>
        simp only [Mem, and_self, iff_false, not_exists, not_and]
        intro d hd
        simp only [inter] at hd
        split at hd
        · simp only [Option.map_eq_some_iff] at hd
          obtain ⟨e, _, rfl⟩ := hd
          exact id
        · contradiction
      | cons x p =>
        simp only [inter]
        split
        · constructor
          · rintro ⟨d, hd, hm⟩
            simp only [Option.map_eq_some_iff] at hd
            obtain ⟨e, he, rfl⟩ := hd
            have h1 := Interval.mem_inter.mp hm.1
            have h2 := ih.mp ⟨e, he, hm.2⟩
            exact ⟨⟨h1.1, h2.1⟩, ⟨h1.2, h2.2⟩⟩
          · rintro ⟨⟨hi, hb⟩, ⟨hj, hc⟩⟩
            obtain ⟨e, he, hm⟩ := ih.mpr ⟨hb, hc⟩
            exact ⟨i.inter j :: e, by rw [he]; rfl, Interval.mem_inter.mpr ⟨hi, hj⟩, hm⟩
        · rename_i hne
          constructor
          · rintro ⟨d, hd, _⟩; contradiction
          · rintro ⟨⟨hi, _⟩, ⟨hj, _⟩⟩
            exact absurd (Interval.nonempty_of_mem (Interval.mem_inter.mpr ⟨hi, hj⟩)) hne

/--
Removes `c` from `b`, one dimension at a time: the parts of `b` below and above `c` are split off,
and the remaining dimensions are only cut inside the overlap.
-/
def carve : Box → Box → Region
  | [], [] => []
  | i :: b, j :: c =>
    if (i.inter j).nonempty then
      (if i.lo < j.lo then [⟨i.lo, j.lo - 1⟩ :: b] else [])
        ++ (if j.hi < i.hi then [⟨j.hi + 1, i.hi⟩ :: b] else [])
        ++ (carve b c).map (i.inter j :: ·)
    else [i :: b]
  | b, _ => [b]

theorem mem_carve {b c : Box} {p : Point} :
    (∃ d ∈ carve b c, Mem d p) ↔ Mem b p ∧ ¬ Mem c p := by
  induction b generalizing c p with
  | nil => cases c <;> cases p <;> simp [carve, Mem]
  | cons i b ih =>
    cases c with
    | nil => cases p <;> simp [carve, Mem]
    | cons j c =>
      cases p with
      | nil =>
        simp only [Mem, false_and, iff_false, not_exists, not_and]
        intro d hd
        simp only [carve] at hd
        split at hd
        · simp only [List.mem_append, List.mem_map] at hd
          rcases hd with (hd | hd) | ⟨e, _, rfl⟩
          · split at hd <;> simp at hd; subst hd; exact id
          · split at hd <;> simp at hd; subst hd; exact id
          · exact id
        · simp at hd; subst hd; exact id
      | cons x p =>
        have ih' := @ih c p
        by_cases hov : (i.inter j).nonempty = true
        · have hle : max i.lo j.lo ≤ min i.hi j.hi := of_decide_eq_true hov
          have hbelow : (∃ d ∈ (if i.lo < j.lo then [⟨i.lo, j.lo - 1⟩ :: b] else []),
              Mem d (x :: p)) ↔ (x ∈ i ∧ x < j.lo) ∧ Mem b p := by
            by_cases h : i.lo < j.lo
            · simp only [h, ite_true, List.mem_singleton, exists_eq_left, Mem, Interval.mem_iff]
              exact and_congr_left' (by omega)
            · simp only [h, ite_false, List.not_mem_nil, false_and, exists_false, false_iff,
                Interval.mem_iff]
              omega
          have habove : (∃ d ∈ (if j.hi < i.hi then [⟨j.hi + 1, i.hi⟩ :: b] else []),
              Mem d (x :: p)) ↔ (x ∈ i ∧ j.hi < x) ∧ Mem b p := by
            by_cases h : j.hi < i.hi
            · simp only [h, ite_true, List.mem_singleton, exists_eq_left, Mem, Interval.mem_iff]
              exact and_congr_left' (by omega)
            · simp only [h, ite_false, List.not_mem_nil, false_and, exists_false, false_iff,
                Interval.mem_iff]
              omega
          have hmid : (∃ d ∈ (carve b c).map (i.inter j :: ·), Mem d (x :: p)) ↔
              (x ∈ i ∧ x ∈ j) ∧ (Mem b p ∧ ¬ Mem c p) := by
            rw [← ih']
            constructor
            · rintro ⟨d, hd, hm⟩
              obtain ⟨e, he, rfl⟩ := List.mem_map.mp hd
              exact ⟨Interval.mem_inter.mp hm.1, e, he, hm.2⟩
            · rintro ⟨hx, e, he, hm⟩
              exact ⟨_, List.mem_map.mpr ⟨e, he, rfl⟩, Interval.mem_inter.mpr hx, hm⟩
          have hj : x ∈ j ↔ ¬ x < j.lo ∧ ¬ j.hi < x := by
            simp only [Interval.mem_iff]; omega
          rw [carve, ite_eq_left hov]
          simp only [List.mem_append, or_and_right, exists_or]
          rw [hbelow, habove, hmid]
          simp only [Mem, hj]
          grind
        · rw [carve, ite_eq_right hov]
          simp only [List.mem_singleton, exists_eq_left, Mem]
          constructor
          · rintro ⟨hi, hb⟩
            refine ⟨⟨hi, hb⟩, fun h => hov ?_⟩
            exact Interval.nonempty_of_mem (Interval.mem_inter.mpr ⟨hi, h.1⟩)
          · exact fun h => h.1

/-- Removes `c` from `b`. Boxes that do not meet `c` are returned whole, which avoids fragmentation. -/
def diff (b c : Box) : Region := if (inter b c).isSome then carve b c else [b]

theorem mem_diff {b c : Box} {p : Point} :
    (∃ d ∈ diff b c, Mem d p) ↔ Mem b p ∧ ¬ Mem c p := by
  unfold diff
  split
  · exact mem_carve
  · rename_i h
    simp only [List.mem_singleton, exists_eq_left]
    refine ⟨fun hb => ⟨hb, fun hc => h ?_⟩, fun h => h.1⟩
    obtain ⟨d, hd, _⟩ := mem_inter.mpr ⟨hb, hc⟩
    simp [hd]

end Box

namespace Region

/-- A point lies in a region when it lies in one of its boxes. -/
def Mem (r : Region) (p : Point) : Prop := ∃ b ∈ r, Box.Mem b p

/-- Intersection of two regions. -/
def inter (r s : Region) : Region := r.flatMap fun b => s.filterMap fun c => b.inter c

theorem mem_inter {r s : Region} {p : Point} : (r.inter s).Mem p ↔ r.Mem p ∧ s.Mem p := by
  simp only [Mem, inter, List.mem_flatMap, List.mem_filterMap]
  constructor
  · rintro ⟨d, ⟨b, hb, c, hc, h⟩, hm⟩
    have := Box.mem_inter.mp ⟨d, h, hm⟩
    exact ⟨⟨b, hb, this.1⟩, ⟨c, hc, this.2⟩⟩
  · rintro ⟨⟨b, hb, h1⟩, ⟨c, hc, h2⟩⟩
    obtain ⟨d, hd, hm⟩ := Box.mem_inter.mpr ⟨h1, h2⟩
    exact ⟨d, ⟨b, hb, c, hc, hd⟩, hm⟩

/-- Removes one box from a region. -/
def diffBox (r : Region) (c : Box) : Region := r.flatMap fun b => b.diff c

theorem mem_diffBox {r : Region} {c : Box} {p : Point} :
    (r.diffBox c).Mem p ↔ r.Mem p ∧ ¬ Box.Mem c p := by
  simp only [Mem, diffBox, List.mem_flatMap]
  constructor
  · rintro ⟨d, ⟨b, hb, hd⟩, hm⟩
    have := Box.mem_diff.mp ⟨d, hd, hm⟩
    exact ⟨⟨b, hb, this.1⟩, this.2⟩
  · rintro ⟨⟨b, hb, h1⟩, h2⟩
    obtain ⟨d, hd, hm⟩ := Box.mem_diff.mpr ⟨h1, h2⟩
    exact ⟨d, ⟨b, hb, hd⟩, hm⟩

/--
Some point of the region, or `none` when it is empty. Boxes with a preferred value in the second
dimension (the source address) are tried first, only to make the point easier to read.
-/
def point? (r : Region) (prefs : List (List Nat) := []) : Option Point :=
  let candidates := r.filter Box.nonempty
  let familiar (b : Box) : Bool :=
    (prefs.getD 1 []).any fun x => decide (x ∈ b.getD 1 ⟨1, 0⟩)
  ((candidates.find? familiar).or candidates.head?).map (Box.sample prefs)

theorem point?_mem {r : Region} {prefs : List (List Nat)} {p : Point}
    (h : r.point? prefs = some p) : r.Mem p := by
  simp only [point?, Option.map_eq_some_iff, Option.or_eq_some_iff] at h
  obtain ⟨b, hb, rfl⟩ := h
  have hb : b ∈ r.filter Box.nonempty := by
    rcases hb with hb | ⟨_, hb⟩
    · exact List.mem_of_find?_eq_some hb
    · exact List.mem_of_head? hb
  have := List.mem_filter.mp hb
  exact ⟨b, this.1, Box.sample_mem this.2 _⟩

theorem not_mem_of_point?_none {r : Region} {prefs : List (List Nat)}
    (h : r.point? prefs = none) (p : Point) : ¬ r.Mem p := by
  simp only [point?, Option.map_eq_none_iff, Option.or_eq_none_iff, List.head?_eq_none_iff] at h
  rintro ⟨b, hb, hm⟩
  have : b ∈ r.filter Box.nonempty := List.mem_filter.mpr ⟨hb, Box.nonempty_of_mem hm⟩
  simp [h.2] at this

end Region

end ConfigGuard
