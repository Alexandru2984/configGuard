import type { Finding, RuleStatus } from "../api/types";
import { type AnnotatedRule, annotate, foldQuiet } from "../lib/annotate";
import { plural, ruleNumbers } from "../lib/labels";
import { ActionTag } from "./ActionTag";
import { FindingItem, type FindingProps } from "./FindingItem";

const marker: Record<RuleStatus, string> = {
  effective: "step-used",
  unreachable: "step-unused",
  redundant: "step-unused",
  inconclusive: "step-unused",
};

function statusText({ rule, coveredBy }: AnnotatedRule): string | null {
  switch (rule.status) {
    case "effective":
      return null;
    case "unreachable":
      return coveredBy.length > 0
        ? `never used, covered by ${ruleNumbers(coveredBy)}`
        : "never used";
    case "redundant":
      return "changes nothing";
    case "inconclusive":
      return "not determined";
  }
}

/** The rules in evaluation order, each with the findings that lead to it. */
export function RuleList({ report, onRule, open }: FindingProps & { open: Finding | undefined }) {
  const { rules, byDefault, general } = annotate(report);
  const items = (findings: Finding[]) =>
    findings.length > 0 && (
      // Padding, not margin, because the rail is as high as the entry.
      <div className="pb-4 pl-15">
        <div className="findings">
          {findings.map((f) => (
            <FindingItem
              key={`${f.code}/${f.subject ?? ""}/${f.rules[0] ?? ""}`}
              finding={f}
              report={report}
              onRule={onRule}
              open={f === open}
            />
          ))}
        </div>
      </div>
    );

  const entry = (annotated: AnnotatedRule) => {
    const { rule, position, findings } = annotated;
    const status = statusText(annotated);
    const unused = rule.status === "unreachable";
    return (
      <li key={rule.id} className={`step-group ${marker[rule.status]}`}>
        <div className="step">
          <span className="step-number">{position}</span>
          <span className="min-w-0">
            {onRule ? (
              <button
                type="button"
                className="text-left underline-offset-3 hover:underline"
                onClick={() => onRule(rule.id)}
                aria-label={`Show rule ${rule.id} in the editor`}
              >
                <code className={unused ? "text-soft line-through" : "font-semibold"}>
                  {rule.id}
                </code>
              </button>
            ) : (
              <code className={unused ? "text-soft line-through" : "font-semibold"}>{rule.id}</code>
            )}
            {status && <span className="ml-3 text-soft">{status}</span>}
            {rule.conditional && !unused && <span className="ml-3 text-soft">may not apply</span>}
            {rule.description && (
              <span className="block text-soft [overflow-wrap:anywhere]">{rule.description}</span>
            )}
          </span>
          <ActionTag action={rule.action} />
        </div>
        {items(findings)}
      </li>
    );
  };

  return (
    <>
      <ol aria-label="Rules in evaluation order" className="text-sm">
        {foldQuiet(rules).map((run) =>
          run.kind === "rule" ? (
            entry(run.rule)
          ) : (
            <li key={`quiet-${run.rules[0]?.position}`} className="step-group step-pass">
              <details>
                <summary className="step cursor-pointer text-soft hover:text-ink">
                  <span />
                  <span className="underline underline-offset-3">
                    {plural(run.rules.length, "rule")} without findings
                  </span>
                </summary>
                <ol start={run.rules[0]?.position}>{run.rules.map(entry)}</ol>
              </details>
            </li>
          ),
        )}
        <li className="step-group step-last">
          <div className="step">
            <span />
            <span>everything else</span>
            <ActionTag action={report.defaultAction} />
          </div>
          {items(byDefault)}
        </li>
      </ol>
      {general.length > 0 && (
        <section className="mt-6">
          <h4 className="mb-1 font-semibold">The policy as a whole</h4>
          <div className="findings">
            {general.map((f) => (
              <FindingItem
                key={f.code}
                finding={f}
                report={report}
                onRule={onRule}
                open={f === open}
              />
            ))}
          </div>
        </section>
      )}
    </>
  );
}
