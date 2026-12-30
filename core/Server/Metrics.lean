import Server.Settings

/-!
# Metrics

Counters in the Prometheus text format, served on the internal port only.
-/

namespace Server

structure Counters where
  /-- Responses by route and status. -/
  responses : List ((String × Nat) × Nat) := []
  analyses : Nat := 0
  analysisMilliseconds : Nat := 0
  slowestAnalysisMilliseconds : Nat := 0
  incomplete : Nat := 0
  rejected : Nat := 0
  storageErrors : Nat := 0
  storageUsage : Option (Nat × Nat) := none

abbrev Metrics := IO.Ref Counters

namespace Metrics

/-- Routes are templates, so the number of entries is small and fixed. -/
def countResponse (m : Metrics) (route : String) (status : Nat) : BaseIO Unit :=
  m.modify fun c =>
    let key := (route, status)
    let old := (c.responses.lookup key).getD 0
    { c with responses := (key, old + 1) :: c.responses.filter (·.1 != key) }

def countAnalysis (m : Metrics) (milliseconds : Nat) (complete : Bool) : BaseIO Unit :=
  m.modify fun c => { c with
    analyses := c.analyses + 1
    analysisMilliseconds := c.analysisMilliseconds + milliseconds
    slowestAnalysisMilliseconds := max c.slowestAnalysisMilliseconds milliseconds
    incomplete := c.incomplete + if complete then 0 else 1 }

def countRejected (m : Metrics) : BaseIO Unit :=
  m.modify fun c => { c with rejected := c.rejected + 1 }

def countStorageError (m : Metrics) : BaseIO Unit :=
  m.modify fun c => { c with storageErrors := c.storageErrors + 1 }

/-- Resident memory in bytes, from `/proc/self/statm` (4 KiB pages). -/
private def residentMemory : IO Nat := do
  try
    let fields := (← IO.FS.readFile "/proc/self/statm").splitOn " "
    return ((fields[1]?.bind String.toNat?).getD 0) * 4096
  catch _ => return 0

def render (m : Metrics) (settings : Settings) (load : Nat) : IO String := do
  let c ← m.get
  let simple := [
    ("configguard_analyses_total", "counter", c.analyses),
    ("configguard_analysis_milliseconds_total", "counter", c.analysisMilliseconds),
    ("configguard_analysis_milliseconds_max", "gauge", c.slowestAnalysisMilliseconds),
    ("configguard_analyses_incomplete_total", "counter", c.incomplete),
    ("configguard_analyses_rejected_total", "counter", c.rejected),
    ("configguard_storage_errors_total", "counter", c.storageErrors),
    ("configguard_analyses_pending", "gauge", load),
    ("configguard_analysis_capacity", "gauge", settings.maxConcurrent + settings.maxQueued),
    ("configguard_storage_enabled", "gauge", if settings.storage then 1 else 0),
    ("configguard_storage_usage_available", "gauge", if c.storageUsage.isSome then 1 else 0),
    ("configguard_storage_report_limit", "gauge", settings.maxStored),
    ("configguard_storage_byte_limit", "gauge", settings.maxStoredBytes),
    ("process_resident_memory_bytes", "gauge", ← residentMemory)]
  let simple := match c.storageUsage with
    | none => simple
    | some (count, bytes) => simple ++ [("configguard_storage_reports", "gauge", count),
        ("configguard_storage_bytes", "gauge", bytes)]
  let lines := simple.map fun (name, type, value) => s!"# TYPE {name} {type}\n{name} {value}\n"
  let responses := c.responses.map fun ((route, status), n) =>
    s!"configguard_http_responses_total\{route=\"{route}\",status=\"{status}\"} {n}\n"
  return String.join lines ++ "# TYPE configguard_http_responses_total counter\n" ++
    String.join responses

end Metrics

end Server
