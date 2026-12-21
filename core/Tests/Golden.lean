import Tests.Harness

/-!
Reports of the sample policies, compared with reviewed output. The amount of work is left out: it
changes with every optimization and says nothing about correctness.
-/

namespace Tests
open ConfigGuard

private def withoutWork : Json → Json
  | .obj fields => .obj (fields.filter (·.1 != "work"))
  | j => j

def golden (dir : System.FilePath) (update : Bool) : TestM Unit := do
  for entry in ← (dir / "policies").readDir do
    let expected := dir / "expected" / entry.fileName
    match readPolicy (← IO.FS.readBinFile entry.path) with
    | .error issues => check entry.fileName false (repr issues |>.pretty)
    | .ok p =>
      let actual := (withoutWork (Render.report (analyze p))).render ++ "\n"
      if update then IO.FS.writeFile expected actual
      check s!"{entry.fileName} matches {expected}"
        ((← expected.pathExists) && (← IO.FS.readFile expected) == actual)

end Tests
