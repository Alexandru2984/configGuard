import type { Finding, Report } from "../api/types";
import { PacketTrace } from "./PacketTrace";
import { SeverityTag } from "./SeverityTag";

export interface FindingProps {
  report: Report;
  /** Shows a rule in the editor. Without an editor, rules are plain text. */
  onRule?: ((id: string) => void) | undefined;
}

/** One line that opens to the explanation, the evidence and the advice. */
export function FindingItem({
  finding,
  report,
  onRule,
  open,
}: FindingProps & { finding: Finding; open: boolean }) {
  return (
    <details open={open} className="finding">
      <summary>
        <span className="w-15 shrink-0">
          <SeverityTag severity={finding.severity} />
        </span>
        <span className="min-w-0 font-semibold [overflow-wrap:anywhere]">{finding.title}</span>
      </summary>
      <div className="space-y-3 pb-4 text-sm leading-relaxed sm:pl-[4.75rem]">
        <p className="max-w-prose [overflow-wrap:anywhere]">{finding.explanation}</p>
        {finding.evidence && (
          <PacketTrace
            evidence={finding.evidence}
            rules={report.rules}
            defaultAction={report.defaultAction}
          />
        )}
        <p className="max-w-prose [overflow-wrap:anywhere]">
          <strong className="font-semibold">What to do: </strong>
          {finding.remediation}
        </p>
        {onRule && finding.rules.length > 0 && (
          <p className="flex flex-wrap gap-x-4 gap-y-1">
            <span className="text-soft">Show in the editor</span>
            {finding.rules.map((id) => (
              <button
                key={id}
                type="button"
                onClick={() => onRule(id)}
                className="link"
                aria-label={`Show rule ${id} in the editor`}
              >
                <code>{id}</code>
              </button>
            ))}
          </p>
        )}
      </div>
    </details>
  );
}
