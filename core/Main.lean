import ConfigGuard

/-!
Command line interface: `configguard analyze FILE`.

Exit status: 0 when no invariant is violated and the analysis is complete, 1 otherwise, 2 when the
document is rejected or cannot be read.
-/

open ConfigGuard

private def usage : IO UInt32 := do
  IO.eprintln "usage: configguard analyze FILE\n       configguard version"
  return 2

/-- Reads at most one byte more than a document may have, so size is checked before memory is used. -/
private def readBounded (path : String) : IO ByteArray :=
  IO.FS.withFile path .read fun h => do
    let mut data := ByteArray.empty
    while data.size ≤ Limits.bytes do
      let chunk ← h.read (Limits.bytes + 1 - data.size).toUSize
      if chunk.isEmpty then break
      data := data ++ chunk
    return data

private def analyzeFile (path : String) : IO UInt32 := do
  let input ← try readBounded path catch e =>
    IO.eprintln s!"cannot read the file: {e}"
    return 2
  match readPolicy input with
  | .error issues =>
    IO.println (Json.render (.obj #[("issues", .arr (issues.map Render.issue))]))
    return 2
  | .ok policy =>
    let report := analyze policy
    IO.println (Render.report report).render
    let violated := report.findings.any (·.kind == .violation)
    return if violated || !report.inconclusive.isEmpty then 1 else 0

def main : List String → IO UInt32
  | ["analyze", path] => analyzeFile path
  | ["version"] => do
    IO.println s!"configguard {engineVersion} (Lean {Lean.versionString})"
    return 0
  | _ => usage
