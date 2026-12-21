import type { Action, Evidence, RuleResult } from "../api/types";
import { plural } from "../lib/labels";
import { traceOf } from "../lib/trace";
import { ActionTag } from "./ActionTag";
import { PacketLine } from "./PacketLine";

interface Props {
  evidence: Evidence;
  rules: RuleResult[];
  defaultAction: Action;
  /** Lists every rule, also those that the packet never reaches. */
  full?: boolean;
}

/** Follows one packet down the rule list to the entry that decides it. */
export function PacketTrace({ evidence, rules, defaultAction, full = false }: Props) {
  const { packet, action } = evidence;
  const { skipped, hidden, decision, later } = traceOf(evidence, rules, full ? rules.length : 3);
  return (
    <figure className="text-sm">
      <figcaption>
        <PacketLine packet={packet} />
      </figcaption>
      <ol className="mt-1.5">
        {hidden > 0 && (
          <li className="step step-pass text-soft">
            <span />
            <span>{plural(hidden, "earlier rule does", "earlier rules do")} not decide</span>
          </li>
        )}
        {skipped.map((s) => (
          <li key={s.id} className="step step-pass text-soft">
            <span className="step-number">{s.position}</span>
            <code>{s.id}</code>
            <span>{s.conditional ? "does not apply" : "no match"}</span>
          </li>
        ))}
        <li className={`step font-semibold ${action === "allow" ? "step-allow" : "step-deny"}`}>
          <span className="step-number">{decision?.position ?? ""}</span>
          {decision ? (
            <span>
              <code>{decision.id}</code>
              {decision.conditional && <span className="font-normal"> if it applies</span>}
            </span>
          ) : (
            <span>default action</span>
          )}
          <ActionTag action={decision ? action : defaultAction} />
        </li>
        {full &&
          later.map((s) => (
            <li key={s.id} className="step text-soft">
              <span className="step-number">{s.position}</span>
              <code>{s.id}</code>
              <span>not reached</span>
            </li>
          ))}
        {!full && later.length > 0 && (
          <li className="step text-soft">
            <span />
            <span>{plural(later.length, "later rule is", "later rules are")} not looked at</span>
          </li>
        )}
      </ol>
    </figure>
  );
}
