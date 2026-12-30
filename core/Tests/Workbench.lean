import Tests.Harness

namespace Tests
open ConfigGuard

private def rejected {α β : Type} : Except α β → Bool
  | .error _ => true
  | .ok _ => false

def workbench (fixtures : System.FilePath) : TestM Unit := do
  for name in ["vps", "docker", "dmz", "database", "vpn"] do
    let text ← IO.FS.readFile (fixtures / "templates" / s!"{name}.json")
    match readPolicy text.toUTF8 with
    | .error _ => check s!"{name} decodes" false
    | .ok policy =>
      let report := analyze policy
      check s!"{name} complete" report.inconclusive.isEmpty
      check s!"{name} invariants hold" (report.invariants.all fun (_, i) =>
        match i with | .holds => true | _ => false)
  let ufw ← IO.FS.readFile (fixtures / "ufw" / "status.txt")
  let fire ← IO.FS.readFile (fixtures / "firewalld" / "public.txt")
  let azure ← IO.FS.readFile (fixtures / "azure" / "nsg.json")
  for (name, reader, input, count) in [
      ("ufw", OtherFirewalls.ufw, ufw, 2),
      ("firewalld", OtherFirewalls.firewalld, fire, 4),
      ("azure", OtherFirewalls.azureNsg, azure, 5)] do
    match reader input {} with
    | .error issues => check name false (reprStr issues)
    | .ok imported =>
      equal s!"{name} rule count" imported.policy.rules.length count
      equal s!"{name} source line count" imported.lines.length count
      check s!"{name} round trips" (readPolicy (Export.policy imported.policy).render.toUTF8).isOk
  check "UFW inactive rejected" (rejected (OtherFirewalls.ufw (ufw.replace "Status: active" "Status: inactive") {}))
  check "UFW application profile rejected" (rejected (OtherFirewalls.ufw (ufw.replace "22/tcp" "OpenSSH") {}))
  check "rich rules rejected" (rejected (OtherFirewalls.firewalld (fire.replace "rich rules:" "rich rules: rule accept") {}))
  check "missing Azure defaults rejected" (rejected (OtherFirewalls.azureNsg (azure.replace "defaultSecurityRules" "omitted") {}))
  let suite ← IO.FS.readFile (fixtures / "suites" / "vps.json")
  match Suite.read suite.toUTF8 with
  | .error issues => check "suite decodes" false (reprStr issues)
  | .ok input =>
    let result := Suite.run input
    check "suite passes" (result.complete && result.passed)
    let failing := { input with checks := input.checks.map (fun c => { c with expect := "allowed" }) }
    let result := Suite.run failing
    check "wrong query expectation fails" (result.complete && !result.passed)
    let moreOpen := { input.policy with rules := [], defaultAction := .allow }
    let gate := Suite.run { policy := moreOpen, checks := [], baseline := some (input.policy, "no-new-allows") }
    check "comparison rejects added access" (gate.complete && !gate.passed)
  check "unknown suite query rejected" (rejected (Suite.read (suite.replace "\"inspect-no-external-ssh\",\n      \"expect\"" "\"unknown-query\",\n      \"expect\"").toUTF8))

end Tests
