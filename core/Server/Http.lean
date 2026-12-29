import Server.Api
import Std.Http

/-!
# HTTP adapter

Connects `Server.Api` to `Std.Http`. TLS, compression and rate limits belong to the reverse proxy;
this server must not be reachable from the public internet.
-/

namespace Server
open Std.Async Std.Http

/-- Reads a request body of at most `limit` bytes. -/
private def readBody (body : Body.Stream) (limit : Nat) : Server.Handler ByteArray := do
  let tooLarge : Failure := {
    status := 413, code := "document_too_large"
    message := s!"Documents have at most {limit} bytes." }
  if let some (.fixed n) ← (body.getKnownSize : Async _) then
    if n > limit then throw tooLarge
  let mut data := ByteArray.empty
  repeat
    let received ← (do try return some (← body.recv) catch _ => return none : Async _)
    -- The client is gone or was too slow. Hardly anyone sees this response, but it is counted.
    let some next := received
      | throw { status := 400, code := "incomplete_document"
                message := "The document was not received completely." }
    let some chunk := next | break
    data := data ++ chunk.data
    if data.size > limit then throw tooLarge
  return data

private def respond (requestId : String) (r : Response) : Async (Std.Http.Response Body.Any) := do
  let status := (Status.ofCode none r.status.toUInt16).getD .internalServerError
  let builder := (Std.Http.Response.withStatus status)
    |>.header! "Cache-Control" "no-store"
    |>.header! "X-Content-Type-Options" "nosniff"
    |>.header! "Content-Security-Policy" "default-src 'none'; frame-ancestors 'none'"
    |>.header! "X-Request-Id" requestId
  let builder := r.headers.foldl (fun b (name, value) => b.header! name value) builder
  match r.body with
  | none => return builder.body (Body.Any.ofBody (← Body.Full.ofString ""))
  | some text =>
    return builder.header! "Content-Type" r.contentType |>.body
      (Body.Any.ofBody (← Body.Full.ofString text))

instance : Std.Http.Server.Handler App where
  onRequest app request := do
    let start ← IO.monoMsNow
    let requestId := ((← Store.newId).take 16).toString
    let method := toString request.line.method
    let contentType := (request.line.headers.get? (.mk "content-type")).map (·.value)
    let reportId := (request.line.headers.get? (.mk "x-report-id")).map (·.value)
    let (route, response) ←
      (Api.handle app requestId method (toString request.line.uri) contentType reportId
        (readBody request.body) : Async _)
    app.metrics.countResponse route response.status
    -- Monitoring polls these two every few seconds.
    let responseBytes : Nat := (response.body.map (·.utf8ByteSize)).getD 0
    unless response.status == 200 && (route == "/api/v1/health" || route == "/metrics") do
      Log.info "request" #[
        ("requestId", requestId), ("method", method), ("route", route),
        ("status", response.status), ("milliseconds", (← IO.monoMsNow) - start),
        ("responseBytes", responseBytes)]
    respond requestId response
  onFailure _ _ := Log.info "connection_failed"

/-- Limits that match what the API needs; the reverse proxy keeps its connections open. -/
def httpConfig : Std.Http.Config where
  maxConnections := 128
  maxRequests := 1000
  maxHeaders := 64
  maxHeaderBytes := 16384
  maxUriLength := 2048
  maxBodySize := 1048576
  maxChunkSize := 1048576
  headerTimeout := 5000
  lingeringTimeout := 10000
  writeTimeout := 30000
  serverName := none

end Server
