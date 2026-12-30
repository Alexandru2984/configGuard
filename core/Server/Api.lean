import ConfigGuard
import Server.Gate
import Server.Log
import Server.Metrics
import Server.Store

/-!
# REST API

Routing and responses, independent of the HTTP library. `api/openapi.yaml` is the public contract.
Clients get a stable error code and a request identifier; details of internal failures only go to
the log.
-/

namespace Server
open ConfigGuard Std.Async

structure App where
  settings : Settings
  gate : Gate
  storagePending : IO.Ref Nat
  metrics : Metrics

structure Response where
  status : Nat
  /-- JSON text, or `none` for an empty body. -/
  body : Option String
  headers : List (String × String) := []
  contentType : String := "application/json; charset=utf-8"

/-- What a client is told about a failure. -/
structure Failure where
  status : Nat
  code : String
  message : String
  issues : Array Issue := #[]
  headers : List (String × String) := []

abbrev Handler := ExceptT Failure Async

namespace Api

private def json (status : Nat) (j : Json) : Response := { status, body := some j.render }

def failure (requestId : String) (f : Failure) : Response :=
  let base : Array (String × Json) :=
    #[("code", f.code), ("message", f.message), ("requestId", requestId)]
  let fields := if f.issues.isEmpty then base
    else base.push ("issues", .arr (f.issues.map Render.issue))
  { json f.status (.obj #[("error", .obj fields)]) with headers := f.headers }

private def notFound : Failure :=
  { status := 404, code := "not_found", message := "There is nothing at this address." }

private def analysisNotFound : Failure :=
  { status := 404, code := "analysis_not_found"
    message := "This analysis does not exist, has expired or was deleted." }

/-- Runs a storage operation on its own thread and hides the reason of a failure. -/
private def storage {α : Type} (app : App) (action : IO α) : Handler α := do
  unless app.settings.storage do
    throw { status := 409, code := "storage_disabled"
            message := "This server does not save analyses." }
  let admitted ← app.storagePending.modifyGet fun n => if n < 8 then (true, n + 1) else (false, n)
  unless admitted do
    throw { status := 503, code := "storage_unavailable"
            message := "Saved analyses are temporarily unavailable.", headers := [("Retry-After", "10")] }
  try
    let task : Task (Except IO.Error α) ← IO.asTask action (prio := .dedicated)
    let result ← (await task : Async (Except IO.Error α))
    match result with
    | .ok a => return a
    | .error _ =>
      app.metrics.countStorageError
      Log.error "storage_failed"
      throw { status := 503, code := "storage_unavailable"
              message := "Saved analyses are temporarily unavailable.", headers := [("Retry-After", "10")] }
  finally
    app.storagePending.modify (· - 1)

/-- The result of reading a document, or a failure with `code` if it is JSON but not valid. -/
private def accept {α : Type} (code message : String) : Except (Array Issue) α → Handler α
  | .ok a => return a
  | .error issues => do
    let malformed := issues.any (·.kind == .syntax)
    throw {
      status := if malformed then 400 else 422
      code := if malformed then "malformed_document" else code
      message := if malformed then "The document cannot be read as JSON." else message
      issues }

/-- Runs a computation when there is room for it. -/
private def admitted {α : Type} (app : App) (job : Unit → α) : Handler α := do
  let some a ← (app.gate.run job : Async (Option α))
    | app.metrics.countRejected
      throw { status := 503, code := "busy", message := "Too many analyses are running. Try again."
              headers := [("Retry-After", "5")] }
  return a

/-- An analysis as text. The report is already JSON and is inserted as is. -/
private def analysisBody (saved : Option Store.Saved) (report : String) : String :=
  let text (f : Store.Saved → String) : String :=
    (match saved with | some s => Json.str (f s) | none => Json.null).render
  s!"\{\"id\":{text (·.id)},\"createdAt\":{text (·.createdAt)},\
    \"expiresAt\":{text (·.expiresAt)},\"report\":{report}}"

private def health (app : App) : Handler Response := do
  let ping : Handler String := do
    storage app Store.ping
    return "ok"
  let state ← if !app.settings.storage then pure "disabled"
    else tryCatchThe Failure ping fun _ => pure "unavailable"
  return json 200 (.obj #[
    ("status", if state == "unavailable" then "degraded" else "ok"), ("storage", state)])

private def version (app : App) : Response :=
  json 200 (.obj #[
    ("engineVersion", engineVersion),
    ("schemaVersion", schemaVersion),
    ("lean", Lean.versionString),
    ("limits", .obj #[
      ("documentBytes", Limits.bytes), ("comparisonBytes", Limits.comparisonBytes), ("rules", Limits.rules), ("zones", Limits.zones),
      ("invariants", Limits.invariants), ("queries", Limits.queries), ("work", workLimit)]),
    ("storage", .obj #[
      ("enabled", app.settings.storage),
      ("retentionHours", if app.settings.storage then app.settings.retentionHours else .null)])])

private def validate (body : ByteArray) : Response :=
  match readPolicy body with
  | .ok p => json 200 (.obj #[
      ("valid", true), ("issues", .arr #[]), ("policy", Render.summary p)])
  | .error issues => json 200 (.obj #[
      ("valid", false), ("issues", .arr (issues.map Render.issue)), ("policy", .null)])

private def createAnalysis (app : App) (store : Bool) (body : ByteArray) : Handler Response := do
  if store && !app.settings.storage then
    throw { status := 409, code := "storage_disabled"
            message := "This server does not save analyses. Repeat the request without 'store'." }
  let start ← IO.monoMsNow
  let result ← admitted app fun () => (readPolicy body).map fun policy =>
    let report := analyze policy
    ((Render.report report).render, report.inconclusive.isEmpty)
  let (report, complete) ← accept "invalid_policy" "The document is not a valid policy." result
  app.metrics.countAnalysis ((← IO.monoMsNow) - start) complete
  unless store do return { status := 200, body := some (analysisBody none report) }
  let some saved ← storage app (Store.save app.settings engineVersion report)
    | throw { status := 503, code := "storage_full", message := "No more analyses can be saved now. \
                Repeat the request without 'store', or try again later."
              headers := [("Retry-After", "600")] }
  return {
    status := 201, body := some (analysisBody (some saved) report)
    headers := [("Location", s!"/api/v1/analyses/{saved.id}")] }

private def createComparison (app : App) (body : ByteArray) : Handler Response := do
  let start ← IO.monoMsNow
  let result ← admitted app fun () => (readVersions body).map fun (before, after) =>
    let c := comparePolicies workLimit before after
    ((Render.comparison before after c).render, c.complete)
  let (report, complete) ← accept "invalid_policy" "A version is not a valid policy." result
  app.metrics.countAnalysis ((← IO.monoMsNow) - start) complete
  return { status := 200, body := some report }

private def createSuite (app : App) (body : ByteArray) : Handler Response := do
  let start ← IO.monoMsNow
  let result ← admitted app fun () => (Suite.read body).map fun suite =>
    let result := Suite.run suite
    (result.body.render, result.complete)
  let (text, complete) ← accept "invalid_suite" "The regression suite is invalid." result
  app.metrics.countAnalysis ((← IO.monoMsNow) - start) complete
  return { status := 200, body := some text }

private def importRules (app : App) (read : Import.Reader) (body : ByteArray) : Handler Response := do
  let decoded ← admitted app fun () =>
    readStrings ["text", "family", "chain", "inInterface", "outInterface", "groups"] ["text"] ["groups"] body
  let fields ← accept "invalid_request" "The request has the wrong fields." decoded
  let one (key : String) : Option String := (fields.lookup key).bind (·.head?)
  let family ← match one "family" with
    | none => pure none
    | some key => match [Family.ipv4, .ipv6].find? (·.key == key) with
      | some f => pure (some f)
      | none => accept "invalid_request" "The request has the wrong fields." <| .error #[{
          kind := .schema, code := "invalid_value", path := "/family"
          message := "Expected one of: ipv4, ipv6." }]
  let result ← admitted app fun () =>
    (read ((one "text").getD "") {
      family, chain := one "chain", input := one "inInterface", output := one "outInterface"
      groups := (fields.lookup "groups").getD [] }).map fun i => (Render.imported i).render
  -- Every problem of the text is about its meaning, since the request itself was fine.
  match result with
  | .ok text => return { status := 200, body := some text }
  | .error issues =>
    throw { status := 422, code := "invalid_rules", message := "The rules cannot be imported.", issues }

private def getAnalysis (app : App) (id : String) : Handler Response := do
  let some saved ← storage app (Store.find id) | throw analysisNotFound
  return { status := 200, body := some (analysisBody (some saved) saved.report) }

private def getFindings (app : App) (id : String) : Handler Response := do
  let some text ← storage app (Store.findings id) | throw analysisNotFound
  return { status := 200, body := some s!"\{\"id\":{(Json.str id).render},\"findings\":{text}}" }

private def deleteAnalysis (app : App) (id : String) : Handler Response := do
  unless ← storage app (Store.delete id) do throw analysisNotFound
  return { status := 204, body := none }

private def metrics (app : App) : Handler Response := do
  return {
    status := 200, body := some (← app.metrics.render app.settings (← app.gate.load))
    contentType := "text/plain; version=0.0.4" }

/-- The endpoints. Those that need the request body get it only once the route is known. -/
private inductive Endpoint
  | plain (run : Handler Response)
  | document (run : ByteArray → Handler Response) (limit : Nat := Limits.bytes)

/-- A path with the methods it supports. `name` stands for the path in logs and metrics. -/
private structure Route where
  name : String
  methods : List (String × Endpoint)

/-- `store` from the query string. Other parameters are errors, so typing mistakes are noticed. -/
private def storeParameter (query : String) : Except Failure Bool :=
  match query with
  | "" | "store=false" => .ok false
  | "store=true" => .ok true
  | _ => .error { status := 400, code := "invalid_parameter"
                  message := "The only parameter is 'store', which is 'true' or 'false'." }

private def route (app : App) (path query : String) (reportId : Option String) : Option Route :=
  match (path.splitOn "/").drop 1 with
  | ["api", "v1", "health"] => some {
      name := "/api/v1/health", methods := [("GET", .plain (health app))] }
  | ["api", "v1", "version"] => some {
      name := "/api/v1/version", methods := [("GET", .plain (pure (version app)))] }
  | ["api", "v1", "policies", "validate"] => some {
      name := "/api/v1/policies/validate"
      methods := [("POST", .document fun body => admitted app fun () => validate body)] }
  | ["api", "v1", "imports", "iptables"] => some {
      name := "/api/v1/imports/iptables"
      methods := [("POST", .document (importRules app @Iptables.read))] }
  | ["api", "v1", "imports", "nftables"] => some {
      name := "/api/v1/imports/nftables"
      methods := [("POST", .document (importRules app @Nftables.read))] }
  | ["api", "v1", "imports", "aws-security-groups"] => some {
      name := "/api/v1/imports/aws-security-groups"
      methods := [("POST", .document (importRules app @SecurityGroups.read))] }
  | ["api", "v1", "imports", "ufw"] => some {
      name := "/api/v1/imports/ufw"
      methods := [("POST", .document (importRules app @OtherFirewalls.ufw))] }
  | ["api", "v1", "imports", "firewalld"] => some {
      name := "/api/v1/imports/firewalld"
      methods := [("POST", .document (importRules app @OtherFirewalls.firewalld))] }
  | ["api", "v1", "imports", "azure-nsg"] => some {
      name := "/api/v1/imports/azure-nsg"
      methods := [("POST", .document (importRules app @OtherFirewalls.azureNsg))] }
  | ["api", "v1", "suites"] => some {
      name := "/api/v1/suites", methods := [("POST", .document (createSuite app) Limits.comparisonBytes)] }
  | ["api", "v1", "comparisons"] => some {
      name := "/api/v1/comparisons"
      methods := [("POST", .document (createComparison app) Limits.comparisonBytes)] }
  | ["api", "v1", "analyses"] => some {
      name := "/api/v1/analyses"
      methods := [("POST", .document fun body => do
        createAnalysis app (← storeParameter query) body)] }
  | ["api", "v1", "reports"] => some {
      name := "/api/v1/reports"
      methods := [
        ("GET", .plain do
          let some id := reportId.filter Store.isId | throw analysisNotFound
          getAnalysis app id),
        ("DELETE", .plain do
          let some id := reportId.filter Store.isId | throw analysisNotFound
          deleteAnalysis app id)] }
  | ["api", "v1", "reports", "findings"] => some {
      name := "/api/v1/reports/findings"
      methods := [("GET", .plain do
        let some id := reportId.filter Store.isId | throw analysisNotFound
        getFindings app id)] }
  | ["api", "v1", "analyses", id] =>
    if !Store.isId id then none else some {
      name := "/api/v1/analyses/{id}"
      methods := [("GET", .plain (getAnalysis app id)), ("DELETE", .plain (deleteAnalysis app id))] }
  | ["api", "v1", "analyses", id, "findings"] =>
    if !Store.isId id then none else some {
      name := "/api/v1/analyses/{id}/findings", methods := [("GET", .plain (getFindings app id))] }
  | ["metrics"] => some { name := "/metrics", methods := [("GET", .plain (metrics app))] }
  | _ => none

/-- The media type without parameters, in lower case. -/
private def mediaType (contentType : String) : String :=
  ((contentType.splitOn ";").headD "").trimAscii.toString.toLower

/--
Answers one request. `readBody` gets the largest accepted size. It is only called for endpoints that
take a document, after the method and the content type have been checked. Requiring the JSON media type
also means that browsers never send such a request across origins without asking first.
-/
def handle (app : App) (requestId method target : String) (contentType reportId : Option String)
    (readBody : Nat → Handler ByteArray) : Async (String × Response) := do
  let (path, query) := match target.splitOn "?" with
    | [path] => (path, "")
    | path :: rest => (path, "?".intercalate rest)
    | [] => ("", "")
  let some r := route app path query reportId | return ("unknown", failure requestId notFound)
  let run : Handler Response := do
    -- The HTTP library leaves out the body of responses to HEAD.
    let some endpoint := r.methods.lookup (if method == "HEAD" then "GET" else method)
      | throw { status := 405, code := "method_not_allowed"
                message := "This address does not support the method."
                headers := [("Allow", ", ".intercalate (r.methods.map (·.1)))] }
    match endpoint with
    | .plain run => run
    | .document run limit =>
      unless contentType.any (mediaType · == "application/json") do
        throw { status := 415, code := "unsupported_media_type"
                message := "Send the document as application/json." }
      run (← readBody limit)
  try
    match ← run.run with
    | .ok response => return (r.name, response)
    | .error f => return (r.name, failure requestId f)
  catch _ =>
    Log.error "request_failed" #[("requestId", requestId)]
    return (r.name, failure requestId {
      status := 500, code := "internal_error", message := "The request could not be processed." })

end Api

end Server
