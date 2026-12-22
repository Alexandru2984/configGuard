import ConfigGuard.Analyze
import ConfigGuard.Compare
import ConfigGuard.Decode
import ConfigGuard.Import

/-!
# JSON output

The shapes produced here are the public contract described in `api/openapi.yaml`.
-/

namespace ConfigGuard

/-- Version of the analysis engine. -/
def engineVersion : String := "0.6.0"

namespace Render

private def optional {α : Type} (f : α → Json) : Option α → Json
  | none => .null
  | some a => f a

private def families (fs : List Family) : Json := .ofList (fun f => .str f.key) fs

def protocolName (n : Nat) : String :=
  if n = Protocol.tcp then "tcp"
  else if n = Protocol.udp then "udp"
  else if n = Protocol.icmp then "icmp"
  else if n = Protocol.icmpv6 then "icmpv6"
  else s!"ip-{n}"

/-- Ports are `null` for protocols that have none. -/
def packet (p : Packet) : Json :=
  let port (n : Nat) : Json :=
    if p.protocol = Protocol.tcp ∨ p.protocol = Protocol.udp then n else .null
  .obj #[
    ("protocol", protocolName p.protocol),
    ("source", Address.render p.source),
    ("sourcePort", port p.sourcePort),
    ("destination", Address.render p.destination),
    ("destinationPort", port p.destinationPort)]

def evidence (e : Evidence) : Json := .obj #[
  ("packet", packet e.packet),
  ("action", e.action.name),
  ("decidedBy", optional .str e.rule)]

def finding (f : Finding) : Json := .obj #[
  ("code", f.code),
  ("class", f.kind.name),
  ("severity", f.severity.name),
  ("title", f.title),
  ("explanation", f.explanation),
  ("remediation", f.remediation),
  ("rules", .ofList .str f.rules),
  ("subject", optional .str f.subject),
  ("evidence", optional evidence f.evidence)]

private def invariant (entry : Invariant × Status) : Json :=
  let (i, status) := entry
  let (name, e?) := match status with
    | .holds => ("holds", none)
    | .violated e => ("violated", some e)
    | .inconclusive => ("inconclusive", none)
  .obj #[
    ("id", i.id),
    ("description", i.description),
    ("expect", i.expect.name),
    ("severity", i.severity.name),
    ("status", name),
    ("evidence", optional evidence e?)]

private def query (q : QueryResult) : Json :=
  let result := match q.allowed, q.denied with
    | .exhausted, _ | _, .exhausted => "inconclusive"
    | .found _, .found _ => "mixed"
    | .found _, .absent => "allowed"
    | .absent, _ => "denied"
  let witness : Search → Json
    | .found p => packet p
    | _ => .null
  .obj #[
    ("id", q.id),
    ("description", q.description),
    ("result", result),
    ("allowedExample", witness q.allowed),
    ("deniedExample", witness q.denied)]

private def rule (entry : Rule × RuleStatus) : Json := .obj #[
  ("id", entry.1.id),
  ("description", entry.1.description),
  ("action", entry.1.action.name),
  ("conditional", entry.1.conditional),
  ("status", entry.2.name)]

def report (r : Report) : Json := .obj #[
  ("engineVersion", engineVersion),
  ("schemaVersion", schemaVersion),
  ("policyName", r.policyName),
  ("policyDescription", r.policyDescription),
  ("partial", r.isPartial),
  ("families", families r.families.list),
  ("defaultAction", r.defaultAction.name),
  ("complete", r.inconclusive.isEmpty),
  ("inconclusive", .ofList .str r.inconclusive),
  ("findings", .ofList finding r.findings),
  ("invariants", .ofList invariant r.invariants),
  ("queries", .ofList query r.queries),
  ("rules", .ofList rule r.rules),
  ("work", .obj #[("used", r.work), ("limit", workLimit)])]

/-- What two versions of a policy do differently. -/
def comparison (before after : Policy) (c : Comparison) : Json :=
  let version (p : Policy) : Json := .obj #[
    ("name", p.name),
    ("description", p.description),
    ("partial", p.isPartial),
    ("rules", p.rules.length)]
  let decision (action : Action) (r : Option Rule) : Json := .obj #[
    ("action", action.name),
    ("decidedBy", optional (.str ·.id) r),
    ("description", ((r.map (·.description)).getD "" : String))]
  let change (d : Change) : Json := .obj #[
    ("packet", packet d.packet),
    ("certain", d.certain before after),
    ("before", decision d.effect.opposite d.before),
    ("after", decision d.effect d.after)]
  .obj #[
    ("engineVersion", engineVersion),
    ("schemaVersion", schemaVersion),
    ("families", families before.families.list),
    ("before", version before),
    ("after", version after),
    ("complete", c.complete),
    ("changes", .ofList change c.changes),
    ("work", .obj #[("used", workLimit - c.fuel), ("limit", workLimit)])]

def issue (i : Issue) : Json := .obj #[
  ("kind", match i.kind with
    | .syntax => "syntax"
    | .schema => "schema"
    | .semantic => "semantic"),
  ("code", i.code),
  ("message", i.message),
  ("path", i.path),
  ("line", optional (fun n : Nat => n) i.line),
  ("column", optional (fun n : Nat => n) i.column)]

/-- The answer to a validation request for a policy that is valid. -/
def summary (p : Policy) : Json := .obj #[
  ("name", p.name),
  ("defaultAction", p.defaultAction.name),
  ("rules", p.rules.length),
  ("zones", p.zones.length),
  ("invariants", p.invariants.length),
  ("queries", p.queries.length)]

/-- An imported policy, with what was chosen and what else could have been. -/
def imported (i : Import.Imported) : Json := .obj #[
  ("format", i.format.name),
  ("family", i.family.key),
  ("families", families i.families),
  ("chain", i.chain),
  ("chains", .ofList .str i.chains),
  ("inInterface", i.input),
  ("outInterface", i.output),
  ("interfaces", .ofList .str i.interfaces),
  ("groups", .ofList .str i.groups),
  ("availableGroups", .ofList (fun g => .obj #[("id", g.id), ("name", g.name)]) i.availableGroups),
  ("policy", Export.policy i.policy),
  ("lines", .ofList (fun n : Nat => n) i.lines),
  ("skipped", .ofList (fun (line, why) => .obj #[("line", line), ("reason", why.name)]) i.skipped)]

end Render

end ConfigGuard
