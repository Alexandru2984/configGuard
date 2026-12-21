import ConfigGuard

/-!
Command line interface.

`analyze` exits with 0 when no invariant is violated and the analysis is complete, with 1 otherwise,
and with 2 when the document is rejected or cannot be read. `import-iptables` prints a policy.
-/

open ConfigGuard

private def usage : IO UInt32 := do
  IO.eprintln "usage: configguard analyze FILE\n       \
    configguard import-iptables FILE [--chain NAME] [--in INTERFACE] [--out INTERFACE]\n       \
    configguard version"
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

private def withFile (path : String) (use : ByteArray → IO UInt32) : IO UInt32 := do
  let input ← try readBounded path catch e =>
    IO.eprintln s!"cannot read the file: {e}"
    return 2
  use input

private def rejected (issues : Array Issue) : IO UInt32 := do
  IO.println (Json.render (.obj #[("issues", .arr (issues.map Render.issue))]))
  return 2

private def analyzeFile (path : String) : IO UInt32 := withFile path fun input => do
  match readPolicy input with
  | .error issues => rejected issues
  | .ok policy =>
    let report := analyze policy
    IO.println (Render.report report).render
    let violated := report.findings.any (·.kind == .violation)
    return if violated || !report.inconclusive.isEmpty then 1 else 0

private def importFile (path : String) (selection : Iptables.Selection) : IO UInt32 :=
  withFile path fun input => do
    let some text := String.fromUTF8? input
      | IO.eprintln "the file is not UTF-8 text"
        return 2
    match Iptables.read text selection with
    | .error issues => rejected issues
    | .ok i =>
      IO.println (Export.policy i.policy).render
      return 0

private def selection (s : Iptables.Selection) : List String → Option Iptables.Selection
  | [] => some s
  | "--chain" :: name :: rest => selection { s with chain := name } rest
  | "--in" :: name :: rest => selection { s with input := name } rest
  | "--out" :: name :: rest => selection { s with output := name } rest
  | _ => none

def main : List String → IO UInt32
  | ["analyze", path] => analyzeFile path
  | "import-iptables" :: path :: options =>
    match selection {} options with
    | some s => importFile path s
    | none => usage
  | ["version"] => do
    IO.println s!"configguard {engineVersion} (Lean {Lean.versionString})"
    return 0
  | _ => usage
