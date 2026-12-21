import ConfigGuard.Box

/-!
# Canonical policy model

A policy is an ordered list of rules with a default action. `docs/policy-semantics.md` is the
prose version of the definitions in this file and in `ConfigGuard.Eval`.
-/

namespace ConfigGuard

inductive Action
  | allow
  | deny
deriving Repr, DecidableEq, Inhabited

namespace Action

/-- The other action. -/
def opposite : Action → Action
  | allow => deny
  | deny => allow

theorem ne_iff_eq_opposite {a b : Action} : a ≠ b ↔ a = b.opposite := by
  cases a <;> cases b <;> simp [opposite]

def name : Action → String
  | allow => "allow"
  | deny => "deny"

end Action

namespace Protocol
def icmp : Nat := 1
def tcp : Nat := 6
def udp : Nat := 17
end Protocol

/-- Largest port number. -/
def maxPort : Nat := 65535

/-- Largest IP protocol number. -/
def maxProtocol : Nat := 255

/-- Largest IPv4 address. -/
def maxAddress : Nat := 4294967295

/-- The header fields that a rule can look at. Protocols without ports carry port `0`. -/
structure Packet where
  protocol : Nat
  source : Nat
  destination : Nat
  sourcePort : Nat
  destinationPort : Nat
deriving Repr, DecidableEq, Inhabited

namespace Packet

/-- Every field is in range, and only TCP and UDP packets have ports. -/
structure WellFormed (p : Packet) : Prop where
  protocol : p.protocol ≤ maxProtocol
  source : p.source ≤ maxAddress
  destination : p.destination ≤ maxAddress
  sourcePort : p.sourcePort ≤ maxPort
  destinationPort : p.destinationPort ≤ maxPort
  portless : p.protocol ≠ Protocol.tcp → p.protocol ≠ Protocol.udp →
    p.sourcePort = 0 ∧ p.destinationPort = 0

def toPoint (p : Packet) : Point :=
  [p.protocol, p.source, p.destination, p.sourcePort, p.destinationPort]

def ofPoint : Point → Option Packet
  | [a, b, c, d, e] => some ⟨a, b, c, d, e⟩
  | _ => none

theorem ofPoint_eq_some {q : Point} {p : Packet} : ofPoint q = some p ↔ q = p.toPoint := by
  constructor
  · intro h
    unfold ofPoint at h
    split at h
    · cases h; rfl
    · contradiction
  · rintro rfl; rfl

end Packet

/-- A matching condition: one finite union of intervals per header field. -/
structure Matcher where
  protocols : List Interval
  source : List Interval
  destination : List Interval
  sourcePorts : List Interval
  destinationPorts : List Interval
deriving Repr, DecidableEq, Inhabited

namespace Matcher

/-- What it means for a packet to satisfy a condition: every field is in one of its intervals. -/
structure Matches (m : Matcher) (p : Packet) : Prop where
  protocol : ∃ i ∈ m.protocols, p.protocol ∈ i
  source : ∃ i ∈ m.source, p.source ∈ i
  destination : ∃ i ∈ m.destination, p.destination ∈ i
  sourcePort : ∃ i ∈ m.sourcePorts, p.sourcePort ∈ i
  destinationPort : ∃ i ∈ m.destinationPorts, p.destinationPort ∈ i

/-- Decides `Matches`. -/
def test (m : Matcher) (p : Packet) : Bool :=
  memUnion m.protocols p.protocol && memUnion m.source p.source &&
    memUnion m.destination p.destination && memUnion m.sourcePorts p.sourcePort &&
    memUnion m.destinationPorts p.destinationPort

theorem test_iff {m : Matcher} {p : Packet} : m.test p = true ↔ m.Matches p := by
  simp only [test, Bool.and_eq_true, memUnion_iff]
  constructor
  · rintro ⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩; exact ⟨h1, h2, h3, h4, h5⟩
  · rintro ⟨h1, h2, h3, h4, h5⟩; exact ⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩

instance (m : Matcher) (p : Packet) : Decidable (m.Matches p) :=
  decidable_of_iff _ test_iff

/-- The condition that matches every packet. -/
def everything : Matcher where
  protocols := [⟨0, maxProtocol⟩]
  source := [⟨0, maxAddress⟩]
  destination := [⟨0, maxAddress⟩]
  sourcePorts := [⟨0, maxPort⟩]
  destinationPorts := [⟨0, maxPort⟩]

theorem everything_test {p : Packet} (h : p.WellFormed) : everything.test p = true := by
  rw [test_iff]
  exact ⟨⟨_, List.mem_singleton.mpr rfl, Nat.zero_le _, h.protocol⟩,
    ⟨_, List.mem_singleton.mpr rfl, Nat.zero_le _, h.source⟩,
    ⟨_, List.mem_singleton.mpr rfl, Nat.zero_le _, h.destination⟩,
    ⟨_, List.mem_singleton.mpr rfl, Nat.zero_le _, h.sourcePort⟩,
    ⟨_, List.mem_singleton.mpr rfl, Nat.zero_le _, h.destinationPort⟩⟩

/-- The condition as a finite union of boxes. -/
def boxes (m : Matcher) : Region :=
  m.protocols.flatMap fun a => m.source.flatMap fun b => m.destination.flatMap fun c =>
    m.sourcePorts.flatMap fun d => m.destinationPorts.map fun e => [a, b, c, d, e]

/-- `boxes.length`, without building the boxes. -/
def boxCount (m : Matcher) : Nat :=
  m.protocols.length * m.source.length * m.destination.length * m.sourcePorts.length *
    m.destinationPorts.length

theorem mem_boxes {m : Matcher} {p : Packet} : m.boxes.Mem p.toPoint ↔ m.Matches p := by
  simp only [Region.Mem, boxes, List.mem_flatMap, List.mem_map]
  constructor
  · rintro ⟨_, ⟨a, ha, b, hb, c, hc, d, hd, e, he, rfl⟩, h1, h2, h3, h4, h5, _⟩
    exact ⟨⟨a, ha, h1⟩, ⟨b, hb, h2⟩, ⟨c, hc, h3⟩, ⟨d, hd, h4⟩, ⟨e, he, h5⟩⟩
  · rintro ⟨⟨a, ha, h1⟩, ⟨b, hb, h2⟩, ⟨c, hc, h3⟩, ⟨d, hd, h4⟩, ⟨e, he, h5⟩⟩
    exact ⟨_, ⟨a, ha, b, hb, c, hc, d, hd, e, he, rfl⟩, h1, h2, h3, h4, h5, trivial⟩

end Matcher

/--
The well-formed packets as a region. TCP, UDP and ICMP come first so that the packets reported as
evidence use a familiar protocol whenever one exists.
-/
def allPackets : Region :=
  let addr : Interval := ⟨0, maxAddress⟩
  let port : Interval := ⟨0, maxPort⟩
  let zero : Interval := .single 0
  [ [.single Protocol.tcp, addr, addr, port, port],
    [.single Protocol.udp, addr, addr, port, port],
    [.single Protocol.icmp, addr, addr, zero, zero],
    [⟨0, 0⟩, addr, addr, zero, zero],
    [⟨2, 5⟩, addr, addr, zero, zero],
    [⟨7, 16⟩, addr, addr, zero, zero],
    [⟨18, maxProtocol⟩, addr, addr, zero, zero] ]

theorem mem_allPackets {p : Packet} : allPackets.Mem p.toPoint ↔ p.WellFormed := by
  constructor
  · rintro ⟨b, hb, hm⟩
    simp only [allPackets, List.mem_cons, List.not_mem_nil, or_false] at hb
    rcases hb with rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    · obtain ⟨⟨h1, h1'⟩, ⟨_, h2⟩, ⟨_, h3⟩, ⟨_, h4⟩, ⟨_, h5⟩, _⟩ := hm
      simp only [Interval.single, Protocol.tcp, Protocol.udp, Protocol.icmp, maxProtocol,
        maxPort] at h1 h1' h4 h5
      refine ⟨?_, h2, h3, ?_, ?_, ?_⟩ <;>
        simp only [Protocol.tcp, Protocol.udp, maxProtocol, maxPort] <;> omega
  · rintro ⟨h1, h2, h3, h4, h5, h6⟩
    have inBox (i d e : Interval) (hb : [i, ⟨0, maxAddress⟩, ⟨0, maxAddress⟩, d, e] ∈ allPackets)
        (hi : p.protocol ∈ i) (hd : p.sourcePort ∈ d) (he : p.destinationPort ∈ e) :
        allPackets.Mem p.toPoint :=
      ⟨_, hb, hi, ⟨Nat.zero_le _, h2⟩, ⟨Nat.zero_le _, h3⟩, hd, he, trivial⟩
    have ports : p.sourcePort ∈ (⟨0, maxPort⟩ : Interval) ∧
        p.destinationPort ∈ (⟨0, maxPort⟩ : Interval) :=
      ⟨⟨Nat.zero_le _, h4⟩, ⟨Nat.zero_le _, h5⟩⟩
    by_cases ht : p.protocol = Protocol.tcp
    · exact inBox (.single Protocol.tcp) _ _ (by simp [allPackets])
        ⟨Nat.le_of_eq ht.symm, Nat.le_of_eq ht⟩ ports.1 ports.2
    by_cases hu : p.protocol = Protocol.udp
    · exact inBox (.single Protocol.udp) _ _ (by simp [allPackets])
        ⟨Nat.le_of_eq hu.symm, Nat.le_of_eq hu⟩ ports.1 ports.2
    have hz := h6 ht hu
    have zeros : p.sourcePort ∈ Interval.single 0 ∧ p.destinationPort ∈ Interval.single 0 := by
      rw [hz.1, hz.2]; decide
    simp only [Protocol.tcp, Protocol.udp, maxProtocol] at ht hu h1
    have pick (lo hi : Nat) (hb : [⟨lo, hi⟩, ⟨0, maxAddress⟩, ⟨0, maxAddress⟩, .single 0, .single 0]
        ∈ allPackets) (hlo : lo ≤ p.protocol) (hhi : p.protocol ≤ hi) :
        allPackets.Mem p.toPoint :=
      inBox ⟨lo, hi⟩ _ _ hb ⟨hlo, hhi⟩ zeros.1 zeros.2
    rcases Nat.lt_or_ge p.protocol 1 with h | h
    · exact pick 0 0 (by simp [allPackets]) (by omega) (by omega)
    rcases Nat.lt_or_ge p.protocol 2 with h' | h'
    · exact pick 1 1 (by simp [allPackets, Interval.single, Protocol.icmp]) (by omega) (by omega)
    rcases Nat.lt_or_ge p.protocol 6 with h'' | h''
    · exact pick 2 5 (by simp [allPackets]) (by omega) (by omega)
    rcases Nat.lt_or_ge p.protocol 17 with h3' | h3'
    · exact pick 7 16 (by simp [allPackets]) (by omega) (by omega)
    · exact pick 18 255 (by simp [allPackets, maxProtocol]) (by omega) (by omega)

/-- One rule of an ordered policy. -/
structure Rule where
  id : String
  description : String := ""
  action : Action
  matcher : Matcher
  /-- Whether the rule has further conditions, about which nothing is known. -/
  conditional : Bool := false
  /-- What the further conditions say. The text has no meaning here, but the same text means the same. -/
  condition : String := ""
deriving Repr, DecidableEq, Inhabited

/-- The well-formed packets that satisfy a condition, as a region. -/
def Matcher.region (m : Matcher) : Region := allPackets.inter m.boxes

theorem Matcher.mem_region {m : Matcher} {p : Packet} :
    m.region.Mem p.toPoint ↔ p.WellFormed ∧ m.Matches p := by
  rw [region, Region.mem_inter, mem_allPackets, mem_boxes]

end ConfigGuard
