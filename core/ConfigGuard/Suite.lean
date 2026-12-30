import ConfigGuard.Render

/-! A bounded regression suite over the same policy analysis and comparison used by the API. -/
namespace ConfigGuard.Suite

structure Expectation where
  id : String
  expect : String

structure Input where
  policy : Policy
  checks : List Expectation
  baseline : Option (Policy × String) := none

private def issue (path message : String) : Array Issue :=
  #[{ kind := .schema, code := "invalid_suite", path, message }]

private def object (j : Json) (keys : List String) (path : String) : Except (Array Issue) Unit := do
  let .obj fields := j | throw (issue path "Expected an object.")
  if fields.any (fun f => !keys.contains f.1) then
    throw (issue path "Unexpected field in regression suite.")

def read (body : ByteArray) : Except (Array Issue) Input := do
  let j ← readJson body Limits.comparisonBytes
  object j ["schemaVersion", "policy", "checks", "baseline", "comparison"] ""
  unless j.field? "schemaVersion" == some (.num 1) do
    throw (issue "/schemaVersion" "Expected regression suite schemaVersion 1.")
  let some document := j.field? "policy" | throw (issue "/policy" "A policy is required.")
  let policy ← (decodePolicy document).mapError (·.map fun i => { i with path := "/policy" ++ i.path })
  let some (.arr entries) := j.field? "checks" | throw (issue "/checks" "Expected a list of query expectations.")
  if entries.size > Limits.queries then throw (issue "/checks" "Too many query expectations.")
  let mut checks : List Expectation := []
  for entry in entries do
    object entry ["id", "expect"] "/checks"
    let some (.str id) := entry.field? "id" | throw (issue "/checks" "Each check needs a query identifier.")
    let some (.str expect) := entry.field? "expect" | throw (issue "/checks" "Each check needs an expected result.")
    unless ["allowed", "denied", "mixed"].contains expect do
      throw (issue "/checks" "Expected allowed, denied or mixed.")
    unless policy.queries.any (·.id == id) do throw (issue "/checks" "Check references an unknown query.")
    if checks.any (·.id == id) then throw (issue "/checks" "Each query can have only one expectation.")
    checks := checks ++ [Expectation.mk id expect]
  let baseline ← match j.field? "baseline", j.field? "comparison" with
    | none, none => pure none
    | some doc, some (.str mode) => do
      unless ["equivalent", "no-new-allows"].contains mode do throw (issue "/comparison" "Expected equivalent or no-new-allows.")
      let before ← (decodePolicy doc).mapError (·.map fun i => { i with path := "/baseline" ++ i.path })
      if let some i := incomparable before policy then throw #[i]
      pure (some (before, mode))
    | _, _ => throw (issue "/baseline" "A baseline and comparison mode must be provided together.")
  if checks.isEmpty && policy.invariants.isEmpty && baseline.isNone then
    throw (issue "/checks" "Declare at least one invariant, query expectation or comparison gate.")
  return {policy, checks, baseline}

private def queryOutcome (q : QueryResult) : String :=
  match q.allowed, q.denied with
  | .exhausted, _ | _, .exhausted => "inconclusive"
  | .found _, .found _ => "mixed"
  | .found _, .absent => "allowed"
  | .absent, _ => "denied"

private structure Check where
  id : String
  kind : String
  expected : String
  actual : String

def Check.passed (c : Check) : Bool := c.actual == c.expected
private def Check.json (c : Check) : Json := .obj #[
  ("id", c.id), ("kind", c.kind), ("expected", c.expected), ("actual", c.actual),
  ("status", if c.actual == "inconclusive" then "inconclusive" else if c.passed then "passed" else "failed")]

structure Result where
  body : Json
  passed : Bool
  complete : Bool

/-- A suite cannot pass when any engine check or comparison is incomplete. -/
def run (s : Input) : Result := Id.run do
  let report := analyze s.policy
  let invariants := report.invariants.map fun (i, status) =>
    let actual := match status with
      | .holds => "holds"
      | .violated _ => "violated"
      | .inconclusive => "inconclusive"
    Check.mk i.id "invariant" "holds" actual
  let queries := s.checks.map fun c =>
    let actual := (report.queries.find? (·.id == c.id)).map queryOutcome |>.getD "inconclusive"
    Check.mk c.id "query" c.expect actual
  let mut checks := invariants ++ queries
  let mut comparison : Json := .null
  let mut complete := report.inconclusive.isEmpty
  if let some (before, mode) := s.baseline then
    let result := comparePolicies workLimit before s.policy
    complete := complete && result.complete
    comparison := Render.comparison before s.policy result
    let passes := if mode == "equivalent" then result.changes.isEmpty else
      !(result.changes.any (·.effect == .allow))
    let actual := if !result.complete then "inconclusive" else if passes then mode else "changed"
    checks := checks ++ [Check.mk "comparison" "comparison" mode actual]
  let passed := complete && checks.all Check.passed
  return { passed, complete, body := .obj #[("passed", passed), ("complete", complete),
    ("checks", .ofList Check.json checks), ("report", Render.report report), ("comparison", comparison)] }

end ConfigGuard.Suite
