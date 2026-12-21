import type { Finding, Report, RuleResult } from "../api/types";

export interface AnnotatedRule {
  rule: RuleResult;
  /** One-based position in the evaluation order. */
  position: number;
  /** Findings that lead to this rule, most severe first. */
  findings: Finding[];
  /** For a rule that is never used: positions of the earlier rules that cover it. */
  coveredBy: number[];
}

export interface Annotated {
  rules: AnnotatedRule[];
  /** Findings that lead to the default action. */
  byDefault: Finding[];
  /** Findings about the policy as a whole. */
  general: Finding[];
}

/**
 * The rule to look at for a finding: the one that decides the evidence, or else the earlier rule
 * that covers an unused one. `null` stands for the default action, `undefined` for no rule at all.
 */
export function ruleBehind(finding: Finding): string | null | undefined {
  if (finding.evidence) return finding.evidence.decidedBy;
  if (finding.code === "default_allow") return null;
  // The affected rule comes first in the list, followed by the rules that cover it.
  return finding.rules[1] ?? finding.rules[0];
}

/** Attaches the findings to the rule list. */
export function annotate(report: Report): Annotated {
  const position = new Map(report.rules.map((r, i) => [r.id, i + 1]));
  const byRule = new Map<string, Finding[]>();
  const coveredBy = new Map<string, number[]>();
  const byDefault: Finding[] = [];
  const general: Finding[] = [];
  for (const finding of report.findings) {
    const id = ruleBehind(finding);
    if (id === null) byDefault.push(finding);
    else if (id === undefined) general.push(finding);
    else byRule.set(id, [...(byRule.get(id) ?? []), finding]);
    const [affected, ...earlier] = finding.rules;
    if (finding.class === "defect" && affected) {
      coveredBy.set(
        affected,
        earlier.flatMap((e) => position.get(e) ?? []),
      );
    }
  }
  return {
    rules: report.rules.map((rule, i) => ({
      rule,
      position: i + 1,
      findings: byRule.get(rule.id) ?? [],
      coveredBy: rule.status === "unreachable" ? (coveredBy.get(rule.id) ?? []) : [],
    })),
    byDefault,
    general,
  };
}

export type Run = { kind: "rule"; rule: AnnotatedRule } | { kind: "quiet"; rules: AnnotatedRule[] };

/** Joins stretches of at least `atLeast` rules that work and have no findings. */
export function foldQuiet(rules: AnnotatedRule[], atLeast = 4): Run[] {
  const runs: Run[] = [];
  let quiet: AnnotatedRule[] = [];
  const flush = () => {
    if (quiet.length >= atLeast) runs.push({ kind: "quiet", rules: quiet });
    else runs.push(...quiet.map((rule) => ({ kind: "rule" as const, rule })));
    quiet = [];
  };
  for (const rule of rules) {
    if (rule.rule.status === "effective" && rule.findings.length === 0) quiet.push(rule);
    else {
      flush();
      runs.push({ kind: "rule", rule });
    }
  }
  flush();
  return runs;
}
