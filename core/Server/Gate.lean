import Std.Async
import Std.Sync.Semaphore

/-!
# Admission control

Analyses are CPU-bound, so only a few run at a time and only a few may wait. Everything beyond that
is rejected immediately. Work runs on dedicated threads and never occupies the threads that serve
connections.
-/

namespace Server
open Std.Async

structure Gate where
  private semaphore : Std.Semaphore
  private pending : IO.Ref Nat
  /-- Running and waiting jobs together. -/
  capacity : Nat

namespace Gate

def new (concurrent queued : Nat) : IO Gate :=
  return {
    semaphore := ← Std.Semaphore.new concurrent, pending := ← IO.mkRef 0
    capacity := concurrent + queued }

/-- Running and waiting jobs. -/
def load (g : Gate) : IO Nat := g.pending.get

/--
Runs a computation when there is room, or returns `none`. The job is a function because Lean is
strict: an argument of type `α`, or `pure` applied to one, would be computed by the caller before
admission is decided.
-/
def run {α : Type} (g : Gate) (job : Unit → α) : Async (Option α) := do
  let admitted ← g.pending.modifyGet fun n => if n < g.capacity then (true, n + 1) else (false, n)
  unless admitted do return none
  try
    let permit ← g.semaphore.acquire
    await permit
    try
      let task := Task.spawn job (prio := .dedicated)
      return some (← await task)
    finally
      g.semaphore.release
  finally
    g.pending.modify (· - 1)

end Gate

end Server
