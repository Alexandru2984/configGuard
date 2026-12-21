import type { Severity } from "../api/types";
import { severityLabel } from "../lib/labels";

const styles: Record<Severity, string> = {
  critical: "bg-deny text-panel",
  high: "bg-deny-tint text-deny",
  medium: "bg-warn-tint text-warn",
  low: "bg-note-tint text-note",
  info: "bg-sunken text-soft",
};

export function SeverityTag({ severity }: { severity: Severity }) {
  return (
    <span
      className={`inline-block shrink-0 rounded px-1.5 py-0.5 text-xs font-semibold ${styles[severity]}`}
    >
      {severityLabel[severity]}
    </span>
  );
}
