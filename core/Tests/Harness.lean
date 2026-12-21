import ConfigGuard

/-! A minimal test runner: checks are counted, failures are printed and the exit status tells. -/

namespace Tests

structure Totals where
  passed : Nat := 0
  failed : Nat := 0

abbrev TestM := StateT Totals IO

def check (name : String) (ok : Bool) (detail : String := "") : TestM Unit := do
  if ok then modify fun t => { t with passed := t.passed + 1 }
  else
    modify fun t => { t with failed := t.failed + 1 }
    IO.eprintln s!"FAIL {name}{if detail.isEmpty then "" else s!": {detail}"}"

def equal {α : Type} [BEq α] [Repr α] (name : String) (actual expected : α) : TestM Unit :=
  check name (actual == expected) s!"expected {repr expected}, got {repr actual}"

/-- Runs one suite and reports its totals. -/
def suite (name : String) (t : TestM Unit) : IO Bool := do
  let start ← IO.monoMsNow
  let (_, totals) ← t.run {}
  IO.println s!"{name}: {totals.passed} passed, {totals.failed} failed ({(← IO.monoMsNow) - start} ms)"
  return totals.failed == 0

end Tests
