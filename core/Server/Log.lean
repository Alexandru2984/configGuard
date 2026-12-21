import ConfigGuard.Json
import Std.Time

/-!
# Structured logs

One JSON object per line on standard output. Callers must not log policy content, addresses of
clients or report identifiers; a report identifier grants access to the report.
-/

namespace Server.Log
open ConfigGuard

/-- Current time in ISO 8601, UTC. -/
def timestamp : IO String := do
  return (Std.Time.DateTime.ofTimestamp (← Std.Time.Timestamp.now) .UTC).toISO8601String

private def write (level event : String) (fields : Array (String × Json)) : IO Unit := do
  let base : Array (String × Json) := #[("time", ← timestamp), ("level", level), ("event", event)]
  let out ← IO.getStdout
  -- A single call keeps lines of concurrent requests apart.
  out.putStr ((Json.obj (base ++ fields)).render ++ "\n")
  out.flush

def info (event : String) (fields : Array (String × Json) := #[]) : IO Unit :=
  write "info" event fields

def error (event : String) (fields : Array (String × Json) := #[]) : IO Unit :=
  write "error" event fields

end Server.Log
