import type { Report } from "../api/types";

export function downloadReport(report: Report) {
  const blob = new Blob([`${JSON.stringify(report, null, 2)}\n`], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  const name = report.policyName
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
  link.href = url;
  link.download = `configguard-${name || "report"}.json`;
  link.click();
  URL.revokeObjectURL(url);
}
