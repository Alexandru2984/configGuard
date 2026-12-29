import type { Report } from "../api/types";
import { describePacket } from "./labels";

function download(title: string, text: string, type: string, extension: string) {
  const blob = new Blob([text], { type });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  const name = title
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
  link.href = url;
  link.download = `configguard-${name.slice(0, 100) || "report"}.${extension}`;
  link.hidden = true;
  document.body.append(link);
  link.click();
  link.remove();
  // Some browsers start reading the URL after the click handler returns.
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** Offers a value as a JSON file whose name contains `title`. */
export function downloadJson(title: string, value: object) {
  download(title, `${JSON.stringify(value, null, 2)}\n`, "application/json", "json");
}

/** Plain text remains readable without the application or a Markdown/HTML renderer. */
export function reportText(report: Report): string {
  const lines = [
    `ConfigGuard analysis: ${report.policyName}`,
    `Engine ${report.engineVersion}, schema ${report.schemaVersion}`,
    `Address families: ${(report.families ?? ["ipv4"]).join(", ")}; default: ${report.defaultAction}`,
    `Analysis: ${report.complete ? "complete" : "incomplete"}`,
    ...(report.partial
      ? ["Scope: partial policy; conclusions apply only to selected traffic."]
      : []),
    "This report concerns the modeled policy. It is not a security certification.",
    report.policyDescription,
    "",
    "INVARIANTS",
    ...report.invariants.map(
      (i) =>
        `${i.id}: ${i.status} (must ${i.expect})${i.evidence ? `; ${describePacket(i.evidence.packet)}: ${i.evidence.action}` : ""}`,
    ),
    "",
    "QUERIES",
    ...report.queries.map(
      (q) =>
        `${q.id}: ${q.result}${q.allowedExample ? `; allowed: ${describePacket(q.allowedExample)}` : ""}${q.deniedExample ? `; denied: ${describePacket(q.deniedExample)}` : ""}`,
    ),
    "",
    "FINDINGS",
    ...report.findings.flatMap((f) => [
      `[${f.severity}] ${f.title} (${f.code})`,
      f.explanation,
      ...(f.evidence
        ? [
            `Evidence: ${describePacket(f.evidence.packet)}; ${f.evidence.action}; ${f.evidence.decidedBy ?? "default action"}`,
          ]
        : []),
      `Remediation: ${f.remediation}`,
      "",
    ]),
    "RULES IN EVALUATION ORDER",
    ...report.rules.map(
      (r, i) =>
        `${i + 1}. ${r.id} — ${r.action}, ${r.status}${r.conditional ? ", conditional" : ""}`,
    ),
    "",
    "INCONCLUSIVE CHECKS",
    ...report.inconclusive,
  ];
  return `${lines.join("\n")}\n`;
}

export function downloadReportText(report: Report) {
  download(report.policyName, reportText(report), "text/plain;charset=utf-8", "txt");
}
