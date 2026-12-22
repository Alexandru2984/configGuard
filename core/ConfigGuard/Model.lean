import ConfigGuard.Address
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
/-- ICMP for IPv6. -/
def icmpv6 : Nat := 58
end Protocol

/-- Largest port number. -/
def maxPort : Nat := 65535

/-- Largest IP protocol number. -/
def maxProtocol : Nat := 255

/--
The header fields that a rule can look at. Addresses are places on the line of all addresses.
Protocols without ports carry port `0`.
-/
structure Packet where
  protocol : Nat
  source : Nat
  destination : Nat
  sourcePort : Nat
  destinationPort : Nat
deriving Repr, DecidableEq, Inhabited

namespace Packet

/--
Every field is in range, both addresses are of one family, and only TCP and UDP packets have ports.
-/
structure WellFormed (p : Packet) : Prop where
  protocol : p.protocol ≤ maxProtocol
  source : p.source ≤ maxAddress
  destination : p.destination ≤ maxAddress
  family : p.source < firstIPv6 ↔ p.destination < firstIPv6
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

/-- The families that a policy is about. -/
inductive Families
  | ipv4
  | ipv6
  | both
deriving Repr, DecidableEq, Inhabited

namespace Families

def list : Families → List Family
  | ipv4 => [.ipv4]
  | ipv6 => [.ipv6]
  | both => [.ipv4, .ipv6]

/-- All addresses of the families, which are neighbors on the line. -/
def addresses : Families → Interval
  | ipv4 => Family.ipv4.addresses
  | ipv6 => Family.ipv6.addresses
  | both => ⟨0, maxAddress⟩

theorem mem_addresses {fs : Families} {x : Nat} :
    x ∈ fs.addresses ↔ ∃ f ∈ fs.list, x ∈ f.addresses := by
  cases fs <;>
    simp [list, addresses, Family.addresses, Interval.mem_iff, firstIPv6, maxAddress] <;> omega

/-- Whether a packet is one that a policy about these families decides. -/
def Has (fs : Families) (p : Packet) : Prop :=
  p.source ∈ fs.addresses ∧ p.destination ∈ fs.addresses

/-- The packets of all policies together are all packets. -/
theorem both_has {p : Packet} (h : p.WellFormed) : both.Has p :=
  ⟨⟨Nat.zero_le _, h.source⟩, ⟨Nat.zero_le _, h.destination⟩⟩

end Families

/-- A single family. -/
def Family.only : Family → Families
  | ipv4 => .ipv4
  | ipv6 => .ipv6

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

/-- The condition that matches every packet of the families. -/
def everything (fs : Families) : Matcher where
  protocols := [⟨0, maxProtocol⟩]
  source := [fs.addresses]
  destination := [fs.addresses]
  sourcePorts := [⟨0, maxPort⟩]
  destinationPorts := [⟨0, maxPort⟩]

theorem everything_test {fs : Families} {p : Packet} (h : p.WellFormed) (hf : fs.Has p) :
    (everything fs).test p = true := by
  rw [test_iff]
  exact ⟨⟨_, List.mem_singleton.mpr rfl, Nat.zero_le _, h.protocol⟩,
    ⟨_, List.mem_singleton.mpr rfl, hf.1⟩,
    ⟨_, List.mem_singleton.mpr rfl, hf.2⟩,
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
Which protocols exist, with the ports of their packets. TCP, UDP and ICMP come first so that the
packets reported as evidence use a familiar protocol whenever one exists.
-/
def protocolKinds : Family → List (Interval × Interval)
  | .ipv4 => [(.single Protocol.tcp, ⟨0, maxPort⟩), (.single Protocol.udp, ⟨0, maxPort⟩),
      (.single Protocol.icmp, .single 0), (.single 0, .single 0), (⟨2, 5⟩, .single 0),
      (⟨7, 16⟩, .single 0), (⟨18, maxProtocol⟩, .single 0)]
  | .ipv6 => [(.single Protocol.tcp, ⟨0, maxPort⟩), (.single Protocol.udp, ⟨0, maxPort⟩),
      (.single Protocol.icmpv6, .single 0), (⟨0, 5⟩, .single 0), (⟨7, 16⟩, .single 0),
      (⟨18, 57⟩, .single 0), (⟨59, maxProtocol⟩, .single 0)]

theorem mem_protocolKinds {f : Family} {protocol sourcePort destinationPort : Nat} :
    (∃ k ∈ protocolKinds f, protocol ∈ k.1 ∧ sourcePort ∈ k.2 ∧ destinationPort ∈ k.2) ↔
      protocol ≤ maxProtocol ∧ sourcePort ≤ maxPort ∧ destinationPort ≤ maxPort ∧
        (protocol ≠ Protocol.tcp → protocol ≠ Protocol.udp →
          sourcePort = 0 ∧ destinationPort = 0) := by
  constructor
  · rintro ⟨k, hk, h1, h2, h3⟩
    cases f <;> simp only [protocolKinds, List.mem_cons, List.not_mem_nil, or_false] at hk <;>
      rcases hk with rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
      simp only [Interval.mem_iff, Interval.single, Protocol.tcp, Protocol.udp, Protocol.icmp,
        Protocol.icmpv6, maxProtocol, maxPort] at h1 h2 h3 ⊢ <;> omega
  · rintro ⟨h1, h2, h3, h4⟩
    have ports : sourcePort ∈ (⟨0, maxPort⟩ : Interval) ∧ destinationPort ∈ (⟨0, maxPort⟩ : Interval) :=
      ⟨⟨Nat.zero_le _, h2⟩, ⟨Nat.zero_le _, h3⟩⟩
    by_cases ht : protocol = Protocol.tcp
    · exact ⟨(.single Protocol.tcp, ⟨0, maxPort⟩), by cases f <;> simp [protocolKinds],
        by simp [ht, Interval.single, Interval.mem_iff], ports⟩
    by_cases hu : protocol = Protocol.udp
    · exact ⟨(.single Protocol.udp, ⟨0, maxPort⟩), by cases f <;> simp [protocolKinds],
        by simp [hu, Interval.single, Interval.mem_iff], ports⟩
    obtain ⟨rfl, rfl⟩ := h4 ht hu
    have other : ∃ k ∈ protocolKinds f, k.2 = .single 0 ∧ protocol ∈ k.1 := by
      simp only [Protocol.tcp, Protocol.udp, maxProtocol] at ht hu h1
      cases f <;> simp only [protocolKinds, List.mem_cons, List.not_mem_nil, or_false,
        exists_eq_or_imp, exists_eq_left, Interval.mem_iff, Interval.single, Protocol.icmp,
        Protocol.icmpv6, maxProtocol, maxPort, Interval.mk.injEq, true_and] <;> omega
    obtain ⟨k, hk, hp, hm⟩ := other
    exact ⟨k, hk, hm, by rw [hp]; decide⟩

/-- The well-formed packets as a region. -/
def allPackets : Region :=
  [Family.ipv4, .ipv6].flatMap fun f =>
    (protocolKinds f).map fun (protocols, ports) =>
      [protocols, f.addresses, f.addresses, ports, ports]

theorem mem_allPackets {p : Packet} : allPackets.Mem p.toPoint ↔ p.WellFormed := by
  have region : allPackets.Mem p.toPoint ↔ ∃ f : Family,
      (∃ k ∈ protocolKinds f, p.protocol ∈ k.1 ∧ p.sourcePort ∈ k.2 ∧ p.destinationPort ∈ k.2) ∧
        p.source ∈ f.addresses ∧ p.destination ∈ f.addresses := by
    simp only [Region.Mem, allPackets, List.mem_flatMap, List.mem_map]
    constructor
    · rintro ⟨_, ⟨f, _, k, hk, rfl⟩, h1, h2, h3, h4, h5, _⟩
      exact ⟨f, ⟨k, hk, h1, h4, h5⟩, h2, h3⟩
    · rintro ⟨f, ⟨k, hk, h1, h4, h5⟩, h2, h3⟩
      exact ⟨_, ⟨f, by cases f <;> simp, k, hk, rfl⟩, h1, h2, h3, h4, h5, trivial⟩
  rw [region]
  simp only [mem_protocolKinds]
  constructor
  · rintro ⟨f, ⟨h1, h4, h5, h6⟩, h2, h3⟩
    cases f <;> simp only [Family.addresses, Interval.mem_iff, firstIPv6, maxAddress] at h2 h3 <;>
      exact ⟨h1, by simp only [maxAddress]; omega, by simp only [maxAddress]; omega,
        by simp only [firstIPv6]; omega, h4, h5, h6⟩
  · rintro ⟨h1, h2, h3, hf, h4, h5, h6⟩
    by_cases h : p.source < firstIPv6
    · exact ⟨.ipv4, ⟨h1, h4, h5, h6⟩, ⟨Nat.zero_le _, Nat.le_sub_one_of_lt h⟩,
        ⟨Nat.zero_le _, Nat.le_sub_one_of_lt (hf.mp h)⟩⟩
    · exact ⟨.ipv6, ⟨h1, h4, h5, h6⟩, ⟨Nat.le_of_not_lt h, h2⟩,
        ⟨Nat.le_of_not_lt fun h' => h (hf.mpr h'), h3⟩⟩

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
