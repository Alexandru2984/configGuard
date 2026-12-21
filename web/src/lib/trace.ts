import type { Action, Evidence, RuleResult } from "../api/types";

export interface Step {
  /** One-based position in the evaluation order. */
  position: number;
  id: string;
  action: Action;
  conditional: boolean;
}

export interface Trace {
  /** Rules that were tried and did not decide, nearest to the decision last. */
  skipped: Step[];
  /** Skipped rules that are left out of the list. */
  hidden: number;
  /** The deciding rule, or `null` when the default action decides. */
  decision: Step | null;
  /** Rules after the decision, which are never looked at. */
  later: Step[];
}

/** How first-match evaluation arrives at the evidence. At most `shown` skipped rules are listed. */
export function traceOf(evidence: Evidence, rules: RuleResult[], shown = 3): Trace {
  const steps = rules.map(({ id, action, conditional }, i) => ({
    position: i + 1,
    id,
    action,
    conditional,
  }));
  const index =
    evidence.decidedBy === null ? -1 : steps.findIndex((s) => s.id === evidence.decidedBy);
  const before = index < 0 ? steps : steps.slice(0, index);
  return {
    skipped: before.slice(-shown),
    hidden: Math.max(0, before.length - shown),
    decision: steps[index] ?? null,
    later: index < 0 ? [] : steps.slice(index + 1),
  };
}
