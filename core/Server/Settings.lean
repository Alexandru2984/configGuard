/-!
# Settings

Read once from the environment. A value that is present but invalid stops the program at startup.
-/

namespace Server

structure Settings where
  host : String
  port : UInt16
  /-- Analyses that run at the same time. -/
  maxConcurrent : Nat
  /-- Analyses that may wait for a free slot; more are rejected. -/
  maxQueued : Nat
  /-- Whether reports can be saved. Requires PostgreSQL. -/
  storage : Bool
  retentionHours : Nat
  /-- Most unexpired reports kept at the same time, which bounds disk use. -/
  maxStored : Nat
  /-- Budget for stored report values (including expired reports until they are purged). -/
  maxStoredBytes : Nat
deriving Repr

namespace Settings

private def nat (name : String) (default low high : Nat) : IO Nat := do
  let some raw ← IO.getEnv name | return default
  match raw.toNat? with
  | some n =>
    if low ≤ n && n ≤ high then return n
    throw (.userError s!"{name} must be between {low} and {high}")
  | none => throw (.userError s!"{name} must be a number")

private def flag (name : String) (default : Bool) : IO Bool := do
  match ← IO.getEnv name with
  | none => return default
  | some "true" => return true
  | some "false" => return false
  | some _ => throw (.userError s!"{name} must be 'true' or 'false'")

def load : IO Settings :=
  return {
    host := (← IO.getEnv "CONFIGGUARD_HOST").getD "127.0.0.1"
    port := (← nat "CONFIGGUARD_PORT" 8080 1 65535).toUInt16
    maxConcurrent := ← nat "CONFIGGUARD_MAX_CONCURRENT" 2 1 64
    maxQueued := ← nat "CONFIGGUARD_MAX_QUEUED" 4 0 1000
    storage := ← flag "CONFIGGUARD_STORAGE" false
    retentionHours := ← nat "CONFIGGUARD_RETENTION_HOURS" 24 1 720
    maxStored := ← nat "CONFIGGUARD_MAX_STORED" 2000 1 1000000
    maxStoredBytes := ← nat "CONFIGGUARD_MAX_STORED_BYTES" 536870912 1 10737418240 }

end Settings

end Server
