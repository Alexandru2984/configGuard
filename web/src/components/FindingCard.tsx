import type { Finding, Report } from "../api/types";
import { PacketTrace } from "./PacketTrace";
import { SeverityTag } from "./SeverityTag";

interface Props {
  finding: Finding;
  report: Report;
  /** Shows a rule in the editor. Without an editor, rules are plain text. */
  onRule?: ((id: string) => void) | undefined;
}

export function FindingCard({ finding, report, onRule }: Props) {
  return (
    <article className="rounded-lg border border-line bg-panel p-4">
      <header className="flex items-start gap-2.5">
        <SeverityTag severity={finding.severity} />
        <h4 className="min-w-0 font-semibold leading-snug [overflow-wrap:anywhere]">
          {finding.title}
        </h4>
      </header>
      <p className="mt-2 max-w-prose text-sm leading-relaxed [overflow-wrap:anywhere]">
        {finding.explanation}
      </p>
      {finding.evidence && (
        <div className="mt-3">
          <PacketTrace
            evidence={finding.evidence}
            rules={report.rules}
            defaultAction={report.defaultAction}
          />
        </div>
      )}
      <p className="mt-3 max-w-prose text-sm leading-relaxed [overflow-wrap:anywhere]">
        <strong className="font-semibold">What to do: </strong>
        {finding.remediation}
      </p>
      {finding.rules.length > 0 && (
        <p className="mt-3 flex flex-wrap items-center gap-1.5 text-sm text-soft">
          <span>{finding.rules.length === 1 ? "Rule" : "Rules"}</span>
          {finding.rules.map((id) =>
            onRule ? (
              <button
                key={id}
                type="button"
                onClick={() => onRule(id)}
                className="rounded border border-line px-1.5 py-0.5 text-ink hover:border-soft"
                aria-label={`Show rule ${id} in the editor`}
              >
                <code>{id}</code>
              </button>
            ) : (
              <code key={id} className="text-ink">
                {id}
              </code>
            ),
          )}
        </p>
      )}
    </article>
  );
}
