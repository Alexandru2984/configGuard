import ConfigGuard.Policy
import ConfigGuard.Prune
import Std.Data.HashSet

/-!
# Analysis

Turns a policy into findings. The decisions about packets come from `findPacket`, `covered` and
`prune`, whose soundness is proved. Choosing the wording, class and severity of a finding is
ordinary code that is covered by tests; `docs/policy-semantics.md` documents the severity rules.
-/

namespace ConfigGuard

inductive FindingClass
  /-- A declared invariant does not hold. -/
  | violation
  /-- A rule certainly does not do what it says. -/
  | defect
  /-- Allowed by the policy and often unintended. -/
  | risk
  /-- Worth knowing; no action required. -/
  | observation
deriving Repr, DecidableEq, Inhabited

def FindingClass.name : FindingClass → String
  | violation => "violation"
  | defect => "defect"
  | risk => "risk"
  | observation => "observation"

/-- A packet together with what the policy does to it. -/
structure Evidence where
  packet : Packet
  action : Action
  /-- The deciding rule, or `none` for the default action. -/
  rule : Option String
deriving Repr, Inhabited

structure Finding where
  code : String
  severity : Severity
  kind : FindingClass
  title : String
  explanation : String
  remediation : String
  /-- Identifiers of the rules involved, the affected rule first. -/
  rules : List String := []
  /-- The invariant or zone the finding is about. -/
  subject : Option String := none
  evidence : Option Evidence := none
deriving Repr, Inhabited

/-- The result of checking an invariant. -/
inductive Status
  | holds
  | violated (evidence : Evidence)
  | inconclusive
deriving Repr, Inhabited

/-- For each action, whether some matching packet gets it. -/
structure QueryResult where
  id : String
  description : String
  allowed : Search
  denied : Search
deriving Repr, Inhabited

inductive RuleStatus
  | effective
  | unreachable
  | redundant
  | inconclusive
deriving Repr, DecidableEq, Inhabited

def RuleStatus.name : RuleStatus → String
  | effective => "effective"
  | unreachable => "unreachable"
  | redundant => "redundant"
  | inconclusive => "inconclusive"

structure Report where
  policyName : String
  policyDescription : String
  isPartial : Bool
  families : Families
  defaultAction : Action
  /-- Rules in evaluation order. -/
  rules : List (Rule × RuleStatus)
  invariants : List (Invariant × Status)
  queries : List QueryResult
  findings : List Finding
  /-- Checks that ended without an answer because the budget ran out. -/
  inconclusive : List String
  /-- Units of work spent. -/
  work : Nat
deriving Inhabited

/-- Units of work available to one analysis. -/
def workLimit : Nat := 4000000

namespace Analyze

/-- State of a running analysis. -/
structure State where
  fuel : Nat
  findings : Array Finding := #[]
  inconclusive : Array String := #[]

abbrev AnalyzeM := StateM State

/-- Runs a bounded computation on the shared budget. -/
private def spend {α : Type} (f : Nat → Nat × α) : AnalyzeM α :=
  modifyGet fun s => let (fuel, a) := f s.fuel; (a, { s with fuel })

private def add (f : Finding) : AnalyzeM Unit :=
  modify fun s => { s with findings := s.findings.push f }

private def unanswered (what : String) : AnalyzeM Unit :=
  modify fun s => { s with inconclusive := s.inconclusive.push what }

/-- What `rules` do with a packet. -/
private def evidence (p : Policy) (rules : List Rule) (packet : Packet) : Evidence where
  packet
  action := evaluate p.defaultAction rules packet
  rule := (decidingRule rules packet).map (·.id)

private def deciderName (e : Evidence) : String :=
  match e.rule with
  | some id => s!"rule '{id}'"
  | none => "the default action"

/-- Names the conditional rules on which the evidence depends. -/
private def caveat (p : Policy) (e : Evidence) : String :=
  let before := p.rules.takeWhile (some ·.id != e.rule)
  let decider := p.rules.filter (some ·.id == e.rule)
  let open' := (before ++ decider).filter fun r => r.conditional && r.matcher.test e.packet
  match open'.map fun r => s!"'{r.id}'" with
  | [] => ""
  | [id] => s!" This depends on the conditional rule {id}."
  | ids => s!" This depends on conditional rules: {", ".intercalate (ids.take 3)}\
      {if ids.length > 3 then " and more" else ""}."

private def checkInvariant (p : Policy) (i : Invariant) : AnalyzeM Status := do
  let rules := favoring i.expect.opposite p.rules
  match ← spend (findPacket p.defaultAction i.expect.opposite rules i.matcher) with
  | .absent => return .holds
  | .exhausted =>
    unanswered s!"invariant '{i.id}'"
    return .inconclusive
  | .found packet =>
    let e := evidence p rules packet
    let (happens, wanted) := match i.expect with
      | .deny => ("allowed", "denied")
      | .allow => ("denied", "allowed")
    add {
      code := "invariant_violated", severity := i.severity, kind := .violation
      title := s!"Invariant '{i.id}' is violated"
      explanation := s!"All matching traffic must be {wanted}, but the packet shown as evidence is \
        {happens} by {deciderName e}.{caveat p e}"
      remediation := match i.expect with
        | .deny => s!"Narrow {deciderName e}, or put a deny rule for this traffic before it."
        | .allow => s!"Put an allow rule for this traffic before {deciderName e}, or narrow it."
      rules := e.rule.toList, subject := some i.id, evidence := some e }
    return .violated e

/-- Whether two conditions match the same well-formed packets. -/
private def sameTraffic (a b : Rule) : AnalyzeM Bool := do
  if a.matcher = b.matcher then return true
  if (← spend (covered · [a] b.matcher)) ≠ .yes then return false
  return (← spend (covered · [b] a.matcher)) = .yes

private def firstSameTraffic (r : Rule) : List Rule → AnalyzeM (Option Rule)
  | [] => return none
  | e :: earlier => do if ← sameTraffic e r then return some e else firstSameTraffic r earlier

/-- The rules that decide the packets of `region`, in order. -/
private def deciders (region : Region) : List Rule → AnalyzeM (List String)
  | [] => return []
  | e :: earlier => do
    if region.isEmpty then return []
    let some rest ← spend (region.diffRules · [e]) | return []
    let ids ← deciders rest earlier
    return if (region.inter e.matcher.boxes).isEmpty then ids else e.id :: ids

/-- Most rule identifiers listed in one finding. -/
private def maxListed : Nat := 10

/-- Explains a rule that is never the first match, given the unconditional rules before it. -/
private def unreachable (p : Policy) (earlier : List Rule) (r : Rule) : AnalyzeM Unit := do
  -- With the rule's own action as default, only packets decided by `earlier` can be found.
  let conflict ← spend (findPacket r.action r.action.opposite earlier r.matcher)
  let e? := match conflict with
    | .found packet => some (evidence p earlier packet)
    | _ => none
  let severity := match e?, r.action with
    | some _, .deny => Severity.high
    | some _, .allow => .medium
    | none, _ => .low
  let effect := match r.action with
    | .deny => "Traffic that this rule should block is allowed"
    | .allow => "Traffic that this rule should allow is blocked"
  match ← firstSameTraffic r earlier with
  | some first =>
    if first.action = r.action then
      add {
        code := "duplicate_rule", severity := .low, kind := .defect
        title := s!"Rule '{r.id}' duplicates rule '{first.id}'"
        explanation := "Both rules match the same traffic and have the same action. The later one \
          is never used."
        remediation := s!"Remove rule '{r.id}'."
        rules := [r.id, first.id] }
    else
      add {
        code := "contradictory_rule", severity, kind := .defect
        title := s!"Rule '{r.id}' contradicts rule '{first.id}'"
        explanation := s!"Both rules match the same traffic but have opposite actions. Rule \
          '{first.id}' comes first, so rule '{r.id}' is never used."
        remediation := "Decide which action is intended and remove the other rule."
        rules := [r.id, first.id], evidence := e? }
  | none =>
    let ids ← deciders r.matcher.region earlier
    let listed := ids.take maxListed
    match e? with
    | some e =>
      add {
        code := "shadowed_rule", severity, kind := .defect
        title := s!"Rule '{r.id}' is shadowed by earlier rules"
        explanation := s!"Earlier rules match everything this rule matches, so it is never used. \
          {effect}: the packet shown as evidence is decided by {deciderName e}."
        remediation := s!"Move rule '{r.id}' before the conflicting rules, or remove it if the \
          current behavior is intended."
        rules := r.id :: listed, evidence := some e }
    | none =>
      -- `exhausted` leaves open whether an earlier rule conflicts.
      let known := conflict == .absent
      add {
        code := "unreachable_rule", severity, kind := .defect
        title := s!"Rule '{r.id}' is unreachable"
        explanation := "Earlier rules match everything this rule matches, so it is never used." ++
          if known then " They all have the same action, so the policy behaves as written." else ""
        remediation := s!"Remove rule '{r.id}'."
        rules := r.id :: listed }
      unless known do unanswered s!"conflicts of rule '{r.id}'"

/-- The unreachable, the redundant and the unresolved rules. -/
private def uselessRules (p : Policy) : AnalyzeM (List Rule × List Rule × List Rule) := do
  if p.rules.all (!·.conditional) then
    let (first, second) ← spend fun fuel =>
      let out := prune p.defaultAction fuel p.rules
      (out.2.fuel, out)
    return (first.dropped, second.dropped, first.unresolved ++ second.unresolved)
  -- A conditional rule does not make later ones unreachable. Redundancy would have to be checked
  -- for every combination of conditional rules, so it is not reported.
  let mut kept := #[]
  let mut dead := #[]
  let mut unknown := #[]
  for r in p.rules do
    let answer ← spend (covered · kept.toList r.matcher)
    if answer = .yes then dead := dead.push r
    else
      if answer = .unknown then unknown := unknown.push r
      unless r.conditional do kept := kept.push r
  return (dead.toList, [], unknown.toList)

private def checkRules (p : Policy) : AnalyzeM (List (Rule × RuleStatus)) := do
  let ids (rules : List Rule) : Std.HashSet String := .ofList (rules.map (·.id))
  let (dead, extra, unknown) ← uselessRules p
  let dead := ids dead
  let extra := ids extra
  let unknown := ids unknown
  let mut earlier := #[]
  let mut out := #[]
  for r in p.rules do
    if dead.contains r.id then
      unreachable p earlier.toList r
      out := out.push (r, .unreachable)
    else if extra.contains r.id then
      add {
        code := "redundant_rule", severity := .info, kind := .observation
        title := s!"Rule '{r.id}' is redundant"
        explanation := "Without this rule, later rules or the default action would treat its \
          traffic the same way. Explicit final rules are often kept for clarity or logging."
        remediation := s!"Remove rule '{r.id}' unless it documents intent."
        rules := [r.id] }
      out := out.push (r, .redundant)
    else if unknown.contains r.id then
      unanswered s!"reachability of rule '{r.id}'"
      out := out.push (r, .inconclusive)
    else
      out := out.push (r, .effective)
    unless r.conditional do earlier := earlier.push r
  return out.toList

/-- `is` without `js`, for one-dimensional interval lists. -/
private def without (is js : List Interval) : AnalyzeM (List Interval) := do
  let some rest ← spend (Region.diffAll · (is.map ([·])) (js.map ([·])))
    | unanswered "exposure of zones"; return []
  return rest.flatten

private def anyPort : List Interval := [⟨0, maxPort⟩]

/-- Services that are rarely meant to be reachable from untrusted networks. -/
def sensitiveServices : List (Nat × String) :=
  [(22, "SSH"), (23, "Telnet"), (135, "MSRPC"), (139, "NetBIOS"), (445, "SMB"),
   (1433, "SQL Server"), (1521, "Oracle"), (2375, "Docker API"), (3306, "MySQL"), (3389, "RDP"),
   (5432, "PostgreSQL"), (5900, "VNC"), (6379, "Redis"), (9200, "Elasticsearch"),
   (11211, "Memcached"), (27017, "MongoDB")]

private def checkBroadRules (p : Policy) (statuses : List (Rule × RuleStatus)) :
    AnalyzeM Unit := do
  -- With a final rule that matches everything, the default action never applies.
  if p.defaultAction = .allow then
    match ← spend (covered · (p.rules.filter (!·.conditional)) (.everything p.families)) with
    | .yes => pure ()
    | .unknown => unanswered "default action coverage"
    | .no =>
      add {
        code := "default_allow", severity := .medium, kind := .risk
        title := "Traffic without a matching rule is allowed"
        explanation := "The default action is allow, so anything the rules forget is let through."
        remediation := "Use deny as the default action and allow the required traffic explicitly." }
  for (r, status) in statuses do
    if r.action = .allow && !r.conditional && status = .effective then
      let whole ← p.families.list.filterM fun f => do
        match ← spend (covered · [r] (.everything f.only)) with
        | .yes => return true
        | .no => return false
        | .unknown =>
          unanswered s!"broad {f.name} coverage of rule '{r.id}'"
          return false
      if let some f := whole.head? then
        let what := if whole = p.families.list then "" else s!"{f.name} "
        add {
          code := "allow_everything", severity := .high, kind := .risk
          title := s!"Rule '{r.id}' allows all {what}traffic"
          explanation := s!"The rule matches every {what}protocol, address and port. Everything \
            that no earlier rule denies is allowed."
          remediation := "Restrict the rule to the traffic that is needed."
          rules := [r.id] }

/--
Traffic from untrusted zones. Addresses that also belong to a more trusted zone are left out, so an
"internet" zone may be declared as `any`.
-/
private def checkZones (p : Policy) : AnalyzeM Unit := do
  let (low, high) := p.zones.partition (·.trust = .untrusted)
  if low.isEmpty then return
  let source ← without (low.flatMap (·.addresses)) (high.flatMap (·.addresses))
  if source.isEmpty then return
  let rules := favoring .allow p.rules
  let base : Matcher := {
    protocols := [⟨0, maxProtocol⟩], source, destination := [p.families.addresses],
    sourcePorts := anyPort, destinationPorts := anyPort }
  for z in high do
    if z.trust = .trusted then
      match ← spend (findPacket p.defaultAction .allow rules
          { base with destination := z.addresses }) with
      | .absent => pure ()
      | .exhausted => unanswered s!"exposure of zone '{z.name}'"
      | .found packet =>
        let e := evidence p rules packet
        add {
          code := "untrusted_to_trusted", severity := .medium, kind := .risk
          title := s!"Untrusted zones can reach trusted zone '{z.name}'"
          explanation := s!"At least one connection is possible: the packet shown as evidence is \
            allowed by {deciderName e}.{caveat p e}"
          remediation := "Route the access through a restricted zone, or declare an invariant that \
            records the exception."
          rules := e.rule.toList, subject := some z.name, evidence := some e }
  let destination := high.flatMap (·.addresses)
  if destination.isEmpty then return
  let mut exposed := #[]
  let mut first : Option Evidence := none
  for (port, service) in sensitiveServices do
    match ← spend (findPacket p.defaultAction .allow rules { base with
        protocols := [.single Protocol.tcp], destination, destinationPorts := [.single port] }) with
    | .absent => pure ()
    | .exhausted => unanswered s!"exposure of {service}"
    | .found packet =>
      exposed := exposed.push s!"{service} ({port})"
      if first.isNone then first := some (evidence p rules packet)
  if let some e := first then
    add {
      code := "sensitive_service_exposed", severity := .high, kind := .risk
      title := "Sensitive services are reachable from untrusted zones"
      explanation := s!"Reachable over TCP: {", ".intercalate exposed.toList}. The evidence shows \
        the first one, allowed by {deciderName e}.{caveat p e}"
      remediation := "Allow these ports only from the networks that administer or use them."
      rules := e.rule.toList, evidence := some e }

private def checkQuery (p : Policy) (q : Query) : AnalyzeM QueryResult := do
  let search (target : Action) :=
    spend (findPacket p.defaultAction target (favoring target p.rules) q.matcher)
  let allowed ← search .allow
  let denied ← search .deny
  if allowed == .exhausted || denied == .exhausted then unanswered s!"query '{q.id}'"
  return { id := q.id, description := q.description, allowed, denied }

/-- A rule without effect in a partial policy can still matter for the traffic that is left out. -/
private def warnAboutRemoval (f : Finding) : Finding :=
  if f.kind = .defect || f.code == "redundant_rule" then
    { f with remediation := f.remediation ++ " The policy covers only part of the traffic that \
        these rules decide, so check first whether the rule matters for the rest." }
  else f

private def run (p : Policy) : AnalyzeM Report := do
  let invariants ← p.invariants.mapM fun i => return (i, ← checkInvariant p i)
  let queries ← p.queries.mapM (checkQuery p)
  let rules ← checkRules p
  checkBroadRules p rules
  checkZones p
  if p.invariants.isEmpty then
    add {
      code := "no_invariants", severity := .info, kind := .observation
      title := "The policy declares no invariants"
      explanation := "Without invariants the analyzer can only look for general problems. It cannot \
        know which traffic must never be allowed."
      remediation := "Declare the isolation and availability requirements of the network." }
  let s ← get
  return {
    policyName := p.name, policyDescription := p.description, isPartial := p.isPartial
    families := p.families, defaultAction := p.defaultAction, rules, invariants, queries
    findings := (s.findings.toList.map fun f => if p.isPartial then warnAboutRemoval f else f).mergeSort
      fun a b => a.severity.rank ≥ b.severity.rank
    inconclusive := s.inconclusive.toList, work := workLimit - s.fuel }

end Analyze

/-- Analyzes a policy within `workLimit` units of work. -/
def analyze (p : Policy) : Report := (Analyze.run p |>.run { fuel := workLimit }).1

end ConfigGuard
