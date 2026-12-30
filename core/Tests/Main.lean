import Tests.Workbench
import Tests.Comparison
import Tests.Decoding
import Tests.Golden
import Tests.Iptables
import Tests.Limits
import Tests.Nftables
import Tests.Properties
import Tests.SecurityGroups
import Tests.Unit

/-! `tests [--update] [SUITE…]` runs the named suites, or all of them. -/

open Tests

def main (args : List String) : IO UInt32 := do
  let fixtures : System.FilePath := "../fixtures"
  let update := args.contains "--update"
  let wanted := args.filter (· != "--update")
  let suites : List (String × TestM Unit) := [
    ("workbench", workbench fixtures), ("addresses", addresses), ("prefixes", prefixes), ("json", json), ("rejected", rejected),
    ("accepted", accepted), ("evaluation", evaluation fixtures),
    ("golden", golden fixtures update), ("limits", limits), ("limits-ipv6", limitsIPv6),
    ("import-samples", importSamples fixtures update), ("import-rejected", importRejected),
    ("import-rules", importRules), ("import-random-1", randomRulesets 1 400),
    ("import-random-2", randomRulesets 2 400), ("nftables-samples", nftablesSamples fixtures update),
    ("nftables-rejected", nftablesRejected), ("nftables-rules", nftablesRules),
    ("nftables-chains", nftablesChains), ("nftables-limits", nftablesLimits),
    ("nftables-kernel", kernelAnswers fixtures),
    ("aws-samples", groupSamples fixtures update), ("aws-rejected", groupsRejected),
    ("aws-rules", groupRules), ("aws-random", randomGroups 1 400),
    ("compare-random-1", randomComparisons 1 500),
    ("compare-random-2", randomComparisons 2 500), ("compare-imports-1", importComparisons 1 300),
    ("compare-imports-2", importComparisons 2 300), ("compare-limits", comparisonLimits),
    ("compare-samples", goldenComparisons fixtures update),
    ("conditional", conditionalPolicies 1 600),
    ("properties-1", randomPolicies 1 1500), ("properties-2", randomPolicies 2 1500),
    ("properties-3", randomPolicies 3 1500), ("properties-4", randomPolicies 4 1500)]
  for name in wanted do
    unless suites.any (·.1 == name) do
      IO.eprintln s!"unknown suite '{name}'"
      return 2
  let mut ok := true
  for (name, t) in suites do
    if wanted.isEmpty || wanted.contains name then
      ok := (← suite name t) && ok
  return if ok then 0 else 1
