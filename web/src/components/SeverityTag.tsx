import type { Severity } from "../api/types";
import { severityLabel } from "../lib/labels";

const styles: Record<Severity, string> = {
  critical: "bg-deny px-1.5 text-page",
  high: "text-deny",
  medium: "text-warn",
  low: "text-soft",
  info: "text-soft font-normal",
};

export function SeverityTag({ severity }: { severity: Severity }) {
  return (
    <span
      className={`inline-block shrink-0 rounded-sm text-[13px] font-semibold ${styles[severity]}`}
    >
      {severityLabel[severity]}
    </span>
  );
}
