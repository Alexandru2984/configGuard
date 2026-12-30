import Server.Http
import Std.Async.Signal

/-! `configguard-server`: serves the API until SIGTERM or SIGINT. Settings come from the environment. -/

open Server Std.Async

private def purgeInterval : Std.Time.Millisecond.Offset := 600000

/-- Deletes expired reports now and then. Reads ignore them in any case. -/
private def purgeLoop (metrics : Metrics) : Async Unit := do
  while true do
    try
      let task : AsyncTask Nat ← IO.asTask Store.purge (prio := .dedicated)
      let n ← await task
      if n > 0 then Log.info "purged" #[("reports", n)]
    catch _ =>
      metrics.countStorageError
      Log.error "purge_failed"
    try
      let task : AsyncTask (Nat × Nat) ← IO.asTask Store.usage (prio := .dedicated)
      let usage ← await task
      metrics.modify fun c => { c with storageUsage := some usage }
    catch _ =>
      metrics.modify fun c => { c with storageUsage := none }
      metrics.countStorageError
      Log.error "storage_usage_failed"
    sleep purgeInterval

private def serve (settings : Settings) : Async Unit := do
  let some address := Std.Net.IPv4Addr.ofString settings.host
    | throw (.userError "CONFIGGUARD_HOST must be an IPv4 address")
  let app : App := {
    settings, gate := ← Gate.new settings.maxConcurrent settings.maxQueued
    storagePending := ← IO.mkRef 0
    metrics := ← IO.mkRef {} }
  let server ← Std.Http.Server.serve (.v4 ⟨address, settings.port⟩) app httpConfig
  Log.info "started" #[
    ("host", settings.host), ("port", settings.port.toNat), ("storage", settings.storage),
    ("maxConcurrent", settings.maxConcurrent), ("maxQueued", settings.maxQueued)]
  if settings.storage then background (purgeLoop app.metrics)
  let term ← Signal.Waiter.mk .sigterm false
  let int ← Signal.Waiter.mk .sigint false
  Selectable.one #[.case term.selector pure, .case int.selector pure]
  Log.info "stopping"
  server.shutdownAndWait

def main : IO UInt32 := do
  try
    (serve (← Settings.load)).block
    -- Ends the purge loop and any analysis whose client is gone.
    IO.Process.exit 0
  catch e =>
    Log.error "startup_failed" #[("reason", toString e)]
    return 1
