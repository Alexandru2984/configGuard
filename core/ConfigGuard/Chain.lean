import ConfigGuard.Eval

/-!
# Chains of rules

Packet filters such as iptables let rules call other chains and return from them, and they have
conditions that a `Matcher` cannot express, such as rate limits. `Chain.flatten` turns such a chain
into an ordinary rule list, in which rules that depend on such conditions are conditional.

The conditions outside the model are arbitrary functions here. `toRules_sound` proves that whatever
a chain can do with a packet, the rule list can do as well. `toRules_exact` proves that without
conditional rules the two agree on every packet.
-/

namespace ConfigGuard

/-- The values that are in both unions. -/
def interUnion (is js : List Interval) : List Interval :=
  is.flatMap fun i => js.filterMap fun j =>
    if (i.inter j).nonempty then some (i.inter j) else none

theorem memUnion_interUnion (is js : List Interval) (x : Nat) :
    memUnion (interUnion is js) x = (memUnion is x && memUnion js x) := by
  rw [Bool.eq_iff_iff, Bool.and_eq_true, memUnion_iff, memUnion_iff, memUnion_iff]
  simp only [interUnion, List.mem_flatMap, List.mem_filterMap]
  constructor
  · rintro ⟨k, ⟨i, hi, j, hj, h⟩, hx⟩
    split at h
    · cases h
      exact ⟨⟨i, hi, (Interval.mem_inter.mp hx).1⟩, ⟨j, hj, (Interval.mem_inter.mp hx).2⟩⟩
    · contradiction
  · rintro ⟨⟨i, hi, hxi⟩, ⟨j, hj, hxj⟩⟩
    have hx := Interval.mem_inter.mpr ⟨hxi, hxj⟩
    exact ⟨_, ⟨i, hi, j, hj, by rw [ite_eq_left (Interval.nonempty_of_mem hx)]⟩, hx⟩

/-- The values of `i` that are not in `j`. -/
def Interval.minus (i j : Interval) : List Interval :=
  (if i.lo < j.lo then [⟨i.lo, min i.hi (j.lo - 1)⟩] else []) ++
    (if j.hi < i.hi then [⟨max i.lo (j.hi + 1), i.hi⟩] else [])

theorem Interval.mem_minus {i j : Interval} {x : Nat} :
    (∃ k ∈ i.minus j, x ∈ k) ↔ x ∈ i ∧ ¬ x ∈ j := by
  simp only [minus, List.mem_append, mem_iff]
  constructor
  · rintro ⟨k, h | h, hx⟩ <;> split at h <;> simp at h <;> subst h <;> simp only at hx <;> omega
  · rintro ⟨hi, hj⟩
    by_cases h : x < j.lo
    · exact ⟨⟨i.lo, min i.hi (j.lo - 1)⟩, Or.inl (by rw [ite_eq_left (by omega)]; simp),
        by simp only; omega⟩
    · exact ⟨⟨max i.lo (j.hi + 1), i.hi⟩, Or.inr (by rw [ite_eq_left (by omega)]; simp),
        by simp only; omega⟩

/-- The values in the first union that are not in the second. -/
def minusUnion (is : List Interval) : List Interval → List Interval
  | [] => is
  | j :: js => minusUnion (is.flatMap (·.minus j)) js

theorem memUnion_minusUnion (is js : List Interval) (x : Nat) :
    memUnion (minusUnion is js) x = (memUnion is x && !memUnion js x) := by
  induction js generalizing is with
  | nil => simp [minusUnion, memUnion]
  | cons j js ih =>
    have step : memUnion (is.flatMap (·.minus j)) x = (memUnion is x && !decide (x ∈ j)) := by
      rw [Bool.eq_iff_iff, Bool.and_eq_true, memUnion_iff, memUnion_iff]
      simp only [List.mem_flatMap, Bool.not_eq_true', decide_eq_false_iff_not]
      constructor
      · rintro ⟨k, ⟨i, hi, hk⟩, hx⟩
        have := Interval.mem_minus.mp ⟨k, hk, hx⟩
        exact ⟨⟨i, hi, this.1⟩, this.2⟩
      · rintro ⟨⟨i, hi, hx⟩, hj⟩
        obtain ⟨k, hk, hx⟩ := Interval.mem_minus.mpr ⟨hx, hj⟩
        exact ⟨k, ⟨i, hi, hk⟩, hx⟩
    rw [minusUnion, ih, step]
    simp only [memUnion, List.any_cons, Bool.not_or, Bool.and_assoc]

namespace Matcher

/-- Both conditions at once. -/
def inter (m n : Matcher) : Matcher where
  protocols := interUnion m.protocols n.protocols
  source := interUnion m.source n.source
  destination := interUnion m.destination n.destination
  sourcePorts := interUnion m.sourcePorts n.sourcePorts
  destinationPorts := interUnion m.destinationPorts n.destinationPorts

theorem test_inter (m n : Matcher) (p : Packet) :
    (m.inter n).test p = (m.test p && n.test p) := by
  simp only [test, inter, memUnion_interUnion]
  ac_rfl

/-- Whether every field has a possible value. -/
def possible (m : Matcher) : Bool :=
  !(m.protocols.isEmpty || m.source.isEmpty || m.destination.isEmpty || m.sourcePorts.isEmpty ||
    m.destinationPorts.isEmpty)

theorem possible_of_test {m : Matcher} {p : Packet} (h : m.test p = true) : m.possible = true := by
  have nonempty {is : List Interval} {x : Nat} (h : memUnion is x = true) : is.isEmpty = false := by
    cases is with
    | nil => simp [memUnion] at h
    | cons => rfl
  simp only [test, Bool.and_eq_true] at h
  obtain ⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩ := h
  simp [possible, nonempty h1, nonempty h2, nonempty h3, nonempty h4, nonempty h5]

/-- `m` without `n`, as conditions that exclude each other. -/
def minus (m n : Matcher) : List Matcher :=
  let a := { m with protocols := interUnion m.protocols n.protocols }
  let b := { a with source := interUnion m.source n.source }
  let c := { b with destination := interUnion m.destination n.destination }
  let d := { c with sourcePorts := interUnion m.sourcePorts n.sourcePorts }
  [ { m with protocols := minusUnion m.protocols n.protocols },
    { a with source := minusUnion m.source n.source },
    { b with destination := minusUnion m.destination n.destination },
    { c with sourcePorts := minusUnion m.sourcePorts n.sourcePorts },
    { d with destinationPorts := minusUnion m.destinationPorts n.destinationPorts } ]

end Matcher

/-- Whether a packet satisfies one of the conditions. -/
def within (ctx : List Matcher) (p : Packet) : Bool := ctx.any (·.test p)

private theorem within_possible (ctx : List Matcher) (p : Packet) :
    within (ctx.filter (·.possible)) p = within ctx p := by
  induction ctx with
  | nil => rfl
  | cons m ctx ih =>
    simp only [within, List.filter_cons, List.any_cons] at ih ⊢
    cases h : m.test p with
    | true => simp [Matcher.possible_of_test h, h]
    | false => split <;> simp [h, ih]

/-- The part of a context that satisfies a condition. -/
def meet (ctx : List Matcher) (m : Matcher) : List Matcher :=
  (ctx.map (·.inter m)).filter (·.possible)

theorem within_meet (ctx : List Matcher) (m : Matcher) (p : Packet) :
    within (meet ctx m) p = (within ctx p && m.test p) := by
  rw [meet, within_possible]
  induction ctx with
  | nil => rfl
  | cons c ctx ih =>
    simp only [within, List.map_cons, List.any_cons, Matcher.test_inter] at ih ⊢
    rw [ih]
    cases c.test p <;> cases m.test p <;> simp

/-- The part of a context that does not satisfy a condition. -/
def without (ctx : List Matcher) (m : Matcher) : List Matcher :=
  (ctx.flatMap (·.minus m)).filter (·.possible)

theorem within_without (ctx : List Matcher) (m : Matcher) (p : Packet) :
    within (without ctx m) p = (within ctx p && !m.test p) := by
  rw [without, within_possible]
  induction ctx with
  | nil => rfl
  | cons c ctx ih =>
    have one : within (c.minus m) p = (c.test p && !m.test p) := by
      simp only [within, Matcher.minus, List.any_cons, List.any_nil, Matcher.test,
        memUnion_interUnion, memUnion_minusUnion, Bool.or_false]
      cases memUnion c.protocols p.protocol <;> cases memUnion m.protocols p.protocol <;>
      cases memUnion c.source p.source <;> cases memUnion m.source p.source <;>
      cases memUnion c.destination p.destination <;>
      cases memUnion m.destination p.destination <;>
      cases memUnion c.sourcePorts p.sourcePort <;>
      cases memUnion m.sourcePorts p.sourcePort <;>
      cases memUnion c.destinationPorts p.destinationPort <;>
      cases memUnion m.destinationPorts p.destinationPort <;> rfl
    simp only [within, List.flatMap_cons, List.any_append, List.any_cons] at ih one ⊢
    rw [ih, one]
    cases c.test p <;> cases m.test p <;> simp

/-- What the conditions outside the model say about a packet. Nothing is assumed about them. -/
abbrev World := Nat → Packet → Bool

/-- A condition, of which a part may be outside the model. -/
structure Condition where
  matcher : Matcher
  /-- The number of the part that is outside the model. -/
  unknown : Option Nat := none
  /--
  Tells the unknown parts of different conditions apart. For `leave`, whose whole condition can end up
  outside the model, it stands for the whole condition.
  -/
  text : String := ""
deriving Repr, Inhabited

def Condition.holds (w : World) (c : Condition) (p : Packet) : Bool :=
  c.matcher.test p && match c.unknown with
    | none => true
    | some n => w n p

/-- The texts on which a rule with this condition depends, given those of the rules that lead to it. -/
def Condition.because (c : Condition) (before : List String) : List String :=
  if c.unknown.isNone then before else c.text :: before

/-- A chain with the chains that it calls. -/
inductive Chain
  | done
  /-- Ends the evaluation with an action. -/
  | decide (c : Condition) (action : Action) (id description : String) (rest : Chain)
  /-- Goes back to the caller. -/
  | leave (c : Condition) (rest : Chain)
  /-- Goes through another chain, and continues here if that does not decide. -/
  | call (c : Condition) (body rest : Chain)
deriving Repr, Inhabited

namespace Chain

/-- The specification: what a chain does with a packet, or `none` if it does not decide. -/
def run (w : World) (p : Packet) : Chain → Option Action
  | done => none
  | decide c a _ _ rest => if c.holds w p then some a else rest.run w p
  | leave c rest => if c.holds w p then none else rest.run w p
  | call c body rest =>
    if c.holds w p then (body.run w p).or (rest.run w p) else rest.run w p

/-- Most parts that the context of a rule may have, and most intervals in a field of a part. -/
def maxParts : Nat := 16
def maxIntervals : Nat := 64

/-- Whether a context is small enough to go on with. -/
def small (ctx : List Matcher) : Bool :=
  ctx.length ≤ maxParts && ctx.all fun m =>
    [m.protocols, m.source, m.destination, m.sourcePorts, m.destinationPorts].all
      (·.length ≤ maxIntervals)

/--
The rules of a chain for the packets of `ctx`. `certain` tells whether all of these packets get here.
If they may not, or if the context would become too large, the rules are conditional. `because` collects
the texts of the conditions on which that depends.
-/
def flatten : Chain → (ctx : List Matcher) → (certain : Bool) → (because : List String := []) →
    List Rule
  | done, _, _, _ => []
  | decide c action id description rest, ctx, certain, because =>
    let condition := "; ".intercalate (c.because because).reverse
    (meet ctx c.matcher).map (fun matcher =>
        { id, description, action, matcher, condition
          conditional := !(certain && c.unknown.isNone) }) ++
      rest.flatten ctx certain because
  | leave c rest, ctx, certain, because =>
    let remaining := without ctx c.matcher
    if c.unknown.isNone && small remaining then rest.flatten remaining certain because
    else rest.flatten ctx false (s!"not ({c.text})" :: because)
  | call c body rest, ctx, certain, because =>
    body.flatten (meet ctx c.matcher) (certain && c.unknown.isNone) (c.because because) ++
      rest.flatten ctx certain because

/-- The action of the first rule that matches. -/
private def first (rules : List Rule) (p : Packet) : Option Action :=
  (decidingRule rules p).map (·.action)

private theorem evaluate_eq_first (default : Action) (rules : List Rule) (p : Packet) :
    evaluate default rules p = (first rules p).getD default := evaluate_eq_decidingRule

private theorem first_append (a b : List Rule) (p : Packet) :
    first (a ++ b) p = (first a p).or (first b p) := by
  simp only [first, decidingRule, List.find?_append]
  cases a.find? (·.matcher.test p) <;> simp

private theorem favoring_append (target : Action) (a b : List Rule) :
    favoring target (a ++ b) = favoring target a ++ favoring target b := by
  simp [favoring, resolve]

/-- The first rule among those made for one step of a chain. -/
private theorem first_made (target : Action) (ctx : List Matcher) (action : Action)
    (id description condition : String) (conditional : Bool) (p : Packet) :
    first (favoring target (ctx.map fun matcher =>
        { id, description, action, matcher, conditional, condition })) p =
      if within ctx p && (!conditional || action = target) then some action else none := by
  induction ctx with
  | nil => rfl
  | cons m ctx ih =>
    simp only [first, decidingRule, within, favoring, resolve, List.map_cons, List.filter_cons,
      List.any_cons] at ih ⊢
    cases hc : (!conditional || Decidable.decide (action = target)) with
    | false => simp [hc]
    | true =>
      by_cases hm : m.test p = true
      · simp [hm]
      · simp only [Bool.not_eq_true] at hm
        simpa [hc, hm] using ih

/-- Rules only match inside the context they were made for. -/
private theorem first_outside {target : Action} {chain : Chain} {ctx : List Matcher}
    {certain : Bool} {because : List String} {p : Packet} (h : within ctx p = false) :
    first (favoring target (chain.flatten ctx certain because)) p = none := by
  induction chain generalizing ctx certain because with
  | done => rfl
  | decide c a id description rest ih =>
    simp only [flatten]
    rw [favoring_append, first_append, first_made, within_meet, h, ih h]; rfl
  | leave c rest ih =>
    simp only [flatten]
    split
    · exact ih (by rw [within_without, h]; rfl)
    · exact ih h
  | call c body rest ihb ihr =>
    simp only [flatten]
    rw [favoring_append, first_append, ihb (by rw [within_meet, h]; rfl), ihr h]; rfl

/-- `found` finds the action `a` whenever it is `real`, and does not make up the other one. -/
private def Covers (a : Action) (real found : Option Action) : Prop :=
  (real = some a → found = some a) ∧ (real = none → found = none ∨ found = some a)

/-- The same for packets that may not get to a chain: `found` is never the other action. -/
private def Permits (a : Action) (real found : Option Action) : Prop :=
  (real = some a → found = some a) ∧ (found = none ∨ found = some a)

private theorem Permits.covers {a : Action} {real found : Option Action}
    (h : Permits a real found) : Covers a real found := ⟨h.1, fun _ => h.2⟩

private theorem Permits.none {a : Action} {real found : Option Action}
    (h : Permits a real found) : Permits a none found := ⟨by simp, h.2⟩

private theorem holds_of_known {w : World} {c : Condition} {p : Packet}
    (h : c.unknown.isNone = true) : c.holds w p = c.matcher.test p := by
  unfold Condition.holds
  cases hc : c.unknown <;> simp_all

private theorem not_holds {w : World} {c : Condition} {p : Packet}
    (h : c.matcher.test p = false) : c.holds w p = false := by
  simp [Condition.holds, h]

private theorem permits (w : World) (a : Action) {chain : Chain} {ctx : List Matcher} {p : Packet}
    {because : List String} (h : within ctx p = true) :
    Permits a (chain.run w p) (first (favoring a (chain.flatten ctx false because)) p) := by
  induction chain generalizing ctx because with
  | done => exact ⟨by simp [run], Or.inl rfl⟩
  | decide c action id description rest ih =>
    have := ih (because := because) h
    simp only [flatten, run]
    rw [favoring_append, first_append, first_made, within_meet, h]
    cases ht : c.matcher.test p with
    | false => simpa [not_holds ht] using this
    | true =>
      by_cases ha : action = a
      · subst ha; exact ⟨by simp, by simp⟩
      · cases hw : c.holds w p <;> simp_all [Permits]
  | leave c rest ih =>
    simp only [flatten, run]
    by_cases hk : (c.unknown.isNone && small (without ctx c.matcher)) = true
    · rw [ite_eq_left hk, holds_of_known (by simp_all)]
      cases ht : c.matcher.test p with
      | true =>
        rw [first_outside (by rw [within_without, ht]; simp)]
        exact ⟨by simp, Or.inl rfl⟩
      | false => simpa using ih (by rw [within_without, h, ht]; rfl)
    · rw [ite_eq_right hk]
      split
      · exact (ih h).none
      · exact ih h
  | call c body rest ihb ihr =>
    simp only [flatten, run, Bool.false_and]
    rw [favoring_append, first_append]
    cases ht : c.matcher.test p with
    | false =>
      rw [first_outside (by rw [within_meet, ht]; simp), not_holds ht]
      simpa using ihr h
    | true =>
      obtain ⟨b1, b2⟩ := ihb (ctx := meet ctx c.matcher) (because := c.because because) (by rw [within_meet, h, ht]; rfl)
      obtain ⟨r1, r2⟩ := ihr (because := because) h
      refine ⟨?_, by rcases b2 with b | b <;> simp [b, r2]⟩
      split <;> intro hr
      · cases hb : body.run w p <;> rcases b2 with b | b <;> simp_all
      · rcases b2 with b | b <;> simp_all

private theorem covers (w : World) (a : Action) {chain : Chain} {ctx : List Matcher} {p : Packet}
    {because : List String} (h : within ctx p = true) :
    Covers a (chain.run w p) (first (favoring a (chain.flatten ctx true because)) p) := by
  induction chain generalizing ctx because with
  | done => exact ⟨by simp [run], fun _ => Or.inl rfl⟩
  | decide c action id description rest ih =>
    have := ih (because := because) h
    simp only [flatten, run, Bool.true_and]
    rw [favoring_append, first_append, first_made, within_meet, h]
    cases ht : c.matcher.test p with
    | false => simpa [not_holds ht] using this
    | true =>
      cases hk : c.unknown.isNone with
      | true => rw [holds_of_known hk, ht]; simp [Covers]
      | false =>
        by_cases ha : action = a
        · subst ha; exact ⟨by simp, by simp⟩
        · cases hw : c.holds w p <;> simp_all [Covers]
  | leave c rest ih =>
    simp only [flatten, run]
    by_cases hk : (c.unknown.isNone && small (without ctx c.matcher)) = true
    · rw [ite_eq_left hk, holds_of_known (by simp_all)]
      cases ht : c.matcher.test p with
      | true =>
        rw [first_outside (by rw [within_without, ht]; simp)]
        exact ⟨by simp, fun _ => Or.inl rfl⟩
      | false => simpa using ih (by rw [within_without, h, ht]; rfl)
    · rw [ite_eq_right hk]
      split
      · exact (permits w a h).none.covers
      · exact (permits w a h).covers
  | call c body rest ihb ihr =>
    simp only [flatten, run, Bool.true_and]
    rw [favoring_append, first_append]
    cases ht : c.matcher.test p with
    | false =>
      rw [first_outside (by rw [within_meet, ht]; simp), not_holds ht]
      simpa using ihr h
    | true =>
      have hm : within (meet ctx c.matcher) p = true := by rw [within_meet, h, ht]; rfl
      obtain ⟨r1, r2⟩ := ihr (because := because) h
      cases hk : c.unknown.isNone with
      | true =>
        obtain ⟨b1, b2⟩ := ihb (because := c.because because) hm
        rw [holds_of_known hk, ht]
        cases hb : body.run w p with
        | none => rcases b2 hb with b | b <;> simp_all [Covers]
        | some x => simp_all [Covers]
      | false =>
        obtain ⟨b1, b2⟩ := permits w a (chain := body) (because := c.because because) hm
        rcases b2 with b | b
        · cases hb : body.run w p <;> cases hw : c.holds w p <;> simp_all [Covers]
        · simp [b, Covers]

/-- The rules of a chain for all packets of the families. -/
def toRules (fs : Families) (chain : Chain) : List Rule :=
  chain.flatten [Matcher.everything fs] true

/--
Whatever the chain does with a packet, the rule list does in the possibility that favors it, for
every behavior of the conditions outside the model. What the rule list rules out, the chain cannot
do either.
-/
theorem toRules_sound (w : World) (chain : Chain) (default : Action) {fs : Families} {p : Packet}
    {a : Action} (hp : p.WellFormed) (hf : fs.Has p) (h : (chain.run w p).getD default = a) :
    evaluate default (favoring a (chain.toRules fs)) p = a := by
  have hw : within [Matcher.everything fs] p = true := by
    simp [within, Matcher.everything_test hp hf]
  have := covers w a (chain := chain) (because := []) hw
  rw [evaluate_eq_first, toRules]
  cases hr : chain.run w p with
  | none => rcases this.2 hr with hf | hf <;> simp_all
  | some x => simp_all [Covers]

/-- Without conditional rules, the rule list and the chain agree on every packet. -/
theorem toRules_exact (w : World) (chain : Chain) (default : Action) {fs : Families} {p : Packet}
    (hp : p.WellFormed) (hf : fs.Has p) (h : ∀ r ∈ chain.toRules fs, r.conditional = false) :
    evaluate default (chain.toRules fs) p = (chain.run w p).getD default := by
  have := toRules_sound w chain default hp hf rfl
  rwa [favoring_eq_self h] at this

/-! ## Several chains for the same packets -/

/-- The same chain with a remark behind the description of its rules. -/
def remark (text : String) : Chain → Chain
  | done => done
  | decide c action id description rest =>
    decide c action id (description ++ text) (rest.remark text)
  | leave c rest => leave c (rest.remark text)
  | call c body rest => call c (body.remark text) (rest.remark text)

theorem run_remark (w : World) (p : Packet) (text : String) (chain : Chain) :
    (chain.remark text).run w p = chain.run w p := by
  induction chain with
  | done => rfl
  | decide c action id description rest ih => simp only [remark, run, ih]
  | leave c rest ih => simp only [remark, run, ih]
  | call c body rest ihb ihr => simp only [remark, run, ihb, ihr]

/-- Leaves what a chain allows to another one, which may depend on the rule that allows it. -/
def refine (next : String → Chain) : Chain → Chain
  | done => done
  | decide c .allow id _ rest => call c (next id) (rest.refine next)
  | decide c .deny id description rest => decide c .deny id description (rest.refine next)
  | leave c rest => leave c (rest.refine next)
  | call c body rest => call c (body.refine next) (rest.refine next)

theorem run_refine {w : World} {p : Packet} {next : String → Chain} {a : Action} (chain : Chain)
    (h : ∀ id, (next id).run w p = some a) :
    (chain.refine next).run w p = (chain.run w p).map fun x => if x = .allow then a else x := by
  induction chain with
  | done => rfl
  | decide c action id description rest ih =>
    cases action <;> simp only [refine, run, h, ih] <;> split <;> simp
  | leave c rest ih => simp only [refine, run, ih]; split <;> rfl
  | call c body rest ihb ihr =>
    simp only [refine, run, ihb, ihr]
    split
    · cases body.run w p <;> simp
    · rfl

/-- A chain that decides every packet: those that its rules leave open get the default action. -/
structure Base where
  chain : Chain
  default : Action
  /-- Names the default action where it has to become a rule. -/
  id : String
  description : String
deriving Repr, Inhabited

def Base.decision (w : World) (p : Packet) (b : Base) : Action := (b.chain.run w p).getD b.default

/-- The condition that every packet of the families satisfies. -/
def always (fs : Families) : Condition := { matcher := .everything fs }

private theorem always_holds {w : World} {fs : Families} {p : Packet} (hp : p.WellFormed)
    (hf : fs.Has p) : (always fs).holds w p = true := by
  simp [always, Condition.holds, Matcher.everything_test hp hf]

/-- One chain that allows a packet if both chains do. -/
def both (fs : Families) (first second : Base) : Base :=
  let next (id : String) : Chain :=
    (call (always fs) second.chain
      (decide (always fs) second.default second.id second.description done)).remark s!" (after {id})"
  let chain := first.chain.refine next
  match first.default with
  | .deny => { first with chain }
  | .allow => { second with chain := call (always fs) chain second.chain }

theorem both_decision (w : World) {fs : Families} {p : Packet} (hp : p.WellFormed) (hf : fs.Has p)
    (first second : Base) :
    (both fs first second).decision w p =
      if first.decision w p = .allow then second.decision w p else .deny := by
  have h (id : String) : ((call (always fs) second.chain (decide (always fs) second.default
      second.id second.description done)).remark s!" (after {id})").run w p =
      some (second.decision w p) := by
    rw [run_remark]
    simp only [run, always_holds hp hf, Base.decision, ite_true]
    cases second.chain.run w p <;> rfl
  unfold both
  cases hd : first.default <;> simp only [Base.decision, run, always_holds hp hf, ite_true,
    run_refine _ h, hd] <;> cases first.chain.run w p <;> simp
  all_goals (rename_i a; cases a <;> simp)

/-- One chain that allows a packet if all of these chains do. -/
def all (fs : Families) (first : Base) : List Base → Base
  | [] => first
  | second :: rest => both fs first (all fs second rest)

/-- Packets have to pass every chain, in whatever order they are asked. -/
theorem all_allows (w : World) {fs : Families} {p : Packet} (hp : p.WellFormed) (hf : fs.Has p)
    (first : Base) (rest : List Base) :
    (all fs first rest).decision w p = .allow ↔ ∀ b ∈ first :: rest, b.decision w p = .allow := by
  induction rest generalizing first with
  | nil => simp [all]
  | cons second rest ih =>
    rw [all, both_decision w hp hf, List.forall_mem_cons, ← ih second]
    split <;> simp_all

end Chain

end ConfigGuard
