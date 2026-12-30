import ConfigGuard

/-!
Command line interface.

`analyze` exits with 0 when no invariant is violated and the analysis is complete, with 1 otherwise,
and with 2 when the document is rejected or cannot be read. `compare` exits with 0 when the versions
decide every packet alike, with 1 when they differ or the comparison is incomplete, and with 2 when a
document is rejected. The commands that begin with `import` print a policy.
-/

open ConfigGuard

private def usage : IO UInt32 := do
  IO.eprintln "usage: configguard analyze FILE\n       \
    configguard compare BEFORE AFTER\n       \
    configguard check-suite FILE\n       \
    configguard import-iptables FILE [--family ipv4|ipv6] [--chain NAME] [--in INTERFACE] \
    [--out INTERFACE]\n       \
    configguard import-nftables FILE [--family ipv4|ipv6] [--chain input|forward|output] \
    [--in INTERFACE] [--out INTERFACE]\n       \
    configguard import-aws-security-groups FILE [--family ipv4|ipv6] [--direction inbound|outbound] \
    [--group ID]…\n       \
    configguard import-ufw FILE [--family ipv4|ipv6] [--chain input|output]\n       \
    configguard import-firewalld FILE [--family ipv4|ipv6]\n       \
    configguard import-azure-nsg FILE [--family ipv4|ipv6] [--direction inbound|outbound]\n       \
    configguard version"
  return 2

/-- Reads at most one byte more than a document may have, so size is checked before memory is used. -/
private def readBounded (path : String) (limit : Nat) : IO ByteArray :=
  IO.FS.withFile path .read fun h => do
    let mut data := ByteArray.empty
    while data.size ≤ limit do
      let chunk ← h.read (limit + 1 - data.size).toUSize
      if chunk.isEmpty then break
      data := data ++ chunk
    return data

private def withFile (path : String) (use : ByteArray → IO UInt32) (limit : Nat := Limits.bytes) : IO UInt32 := do
  let input ← try readBounded path limit catch e =>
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

private def compareFiles (beforePath afterPath : String) : IO UInt32 :=
  withFile beforePath fun first => withFile afterPath fun second => do
    let read (name : String) (input : ByteArray) : Except (Array Issue) Policy :=
      (readPolicy input).mapError (·.map fun i => { i with path := s!"/{name}{i.path}" })
    match read "before" first, read "after" second with
    | .ok before, .ok after =>
      if let some issue := incomparable before after then return ← rejected #[issue]
      let c := comparePolicies workLimit before after
      IO.println (Render.comparison before after c).render
      return if c.changes.isEmpty && c.complete then 0 else 1
    | .error issues, .ok _ | .ok _, .error issues => rejected issues
    | .error issues, .error more => rejected (issues ++ more)

private def checkSuite (path : String) : IO UInt32 := withFile path (fun input => do
  match Suite.read input with
  | .error issues => rejected issues
  | .ok suite =>
    let result := Suite.run suite
    IO.println result.body.render
    return if result.passed then 0 else 1) Limits.comparisonBytes

private def selection (s : Import.Selection) : List String → Option Import.Selection
  | [] => some s
  | "--family" :: "ipv4" :: rest => selection { s with family := some .ipv4 } rest
  | "--family" :: "ipv6" :: rest => selection { s with family := some .ipv6 } rest
  | "--chain" :: name :: rest => selection { s with chain := name } rest
  | "--in" :: name :: rest => selection { s with input := name } rest
  | "--out" :: name :: rest => selection { s with output := name } rest
  | "--direction" :: name :: rest => selection { s with chain := name } rest
  | "--group" :: id :: rest => selection { s with groups := s.groups ++ [id] } rest
  | _ => none

private def importFile (read : Import.Reader) (path : String) (options : List String) :
    IO UInt32 := do
  let some selection := selection {} options | usage
  withFile path fun input => do
    let some text := String.fromUTF8? input
      | IO.eprintln "the file is not UTF-8 text"
        return 2
    match read text selection with
    | .error issues => rejected issues
    | .ok i =>
      IO.println (Export.policy i.policy).render
      return 0

def main : List String → IO UInt32
  | ["analyze", path] => analyzeFile path
  | ["compare", before, after] => compareFiles before after
  | ["check-suite", path] => checkSuite path
  | "import-iptables" :: path :: options => importFile @Iptables.read path options
  | "import-nftables" :: path :: options => importFile @Nftables.read path options
  | "import-aws-security-groups" :: path :: options => importFile @SecurityGroups.read path options
  | "import-ufw" :: path :: options => importFile @OtherFirewalls.ufw path options
  | "import-firewalld" :: path :: options => importFile @OtherFirewalls.firewalld path options
  | "import-azure-nsg" :: path :: options => importFile @OtherFirewalls.azureNsg path options
  | ["version"] => do
    IO.println s!"configguard {engineVersion} (Lean {Lean.versionString})"
    return 0
  | _ => usage
