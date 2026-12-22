import ConfigGuard
import Lean.Elab.Command
import Lean.Util.CollectAxioms

/-!
Fails the build when a declaration of the engine depends on anything but Lean's three standard
axioms. This catches `sorry`, `native_decide` and axioms added by mistake.
-/

open Lean Elab Command

private def standard : List Name := [``propext, ``Classical.choice, ``Quot.sound]

/-- The theorems that the documentation relies on. -/
private def advertised : List Name := [
  ``ConfigGuard.evaluate_eq_iff, ``ConfigGuard.evaluate_of_no_match,
  ``ConfigGuard.firstMatch_deterministic, ``ConfigGuard.firstMatch_total,
  ``ConfigGuard.Prefix.mem_toInterval_iff_bits, ``ConfigGuard.Prefix.mem_family,
  ``ConfigGuard.parseDecimal_eq_some, ``ConfigGuard.IPv4.parse_eq_some,
  ``ConfigGuard.IPv6.parse_eq_some, ``ConfigGuard.Address.parse_eq_some,
  ``ConfigGuard.Address.parseRange_eq_some, ``ConfigGuard.Address.parse_render,
  ``ConfigGuard.Prefix.parse_eq_some, ``ConfigGuard.Prefix.parse_mem_family,
  ``ConfigGuard.mem_allPackets,
  ``ConfigGuard.findPacket_found, ``ConfigGuard.findPacket_absent, ``ConfigGuard.covered_yes,
  ``ConfigGuard.covered_no, ``ConfigGuard.prune_equivalent, ``ConfigGuard.orderByPriority_perm,
  ``ConfigGuard.orderByPriority_sorted, ``ConfigGuard.favoring_complete,
  ``ConfigGuard.Chain.toRules_sound, ``ConfigGuard.Chain.toRules_exact,
  ``ConfigGuard.Chain.all_allows, ``ConfigGuard.dropCovered_equivalent,
  ``ConfigGuard.SecurityGroups.allowing_iff,
  ``ConfigGuard.comparePolicies_sound, ``ConfigGuard.comparePolicies_complete,
  ``ConfigGuard.comparePolicies_same, ``ConfigGuard.Change.certain_sound]

run_cmd do
  let env ← getEnv
  let own := env.constants.fold (init := #[]) fun acc name info =>
    if (`ConfigGuard).isPrefixOf name || (`_private.ConfigGuard).isPrefixOf name then
      acc.push (name, info)
    else acc
  let mut checked : Nat := 0
  for (name, info) in own do
    if info matches .axiomInfo _ then throwError "'{name}' is an axiom"
    unless info matches .thmInfo _ do continue
    let extra := (← liftCoreM (collectAxioms name)).filter (!standard.contains ·)
    unless extra.isEmpty do throwError "'{name}' depends on {extra}"
    checked := checked + 1
  for name in advertised do
    unless (env.find? name).any (· matches .thmInfo _) do throwError "'{name}' is not a theorem"
  if checked < 60 then throwError "only {checked} theorems were found"
  logInfo m!"{checked} theorems depend on standard axioms only"
