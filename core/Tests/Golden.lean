import Tests.Harness

/-! Complete reports of the sample policies, compared with reviewed output. -/

namespace Tests
open ConfigGuard

def golden (dir : System.FilePath) (update : Bool) : TestM Unit := do
  for entry in ← (dir / "policies").readDir do
    let expected := dir / "expected" / entry.fileName
    match readPolicy (← IO.FS.readBinFile entry.path) with
    | .error issues => check entry.fileName false (repr issues |>.pretty)
    | .ok p =>
      let actual := (Render.report (analyze p)).render ++ "\n"
      if update then IO.FS.writeFile expected actual
      check s!"{entry.fileName} matches {expected}"
        ((← expected.pathExists) && (← IO.FS.readFile expected) == actual)

end Tests
