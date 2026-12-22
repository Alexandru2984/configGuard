import type { ImportedPolicy, Report } from "../api/types";

/** Text in the first part of a document that only iptables writes. */
const start = /^(?:\*(?:filter|nat|mangle|raw|security)\s*$|(?:\[\d+:\d+\] )?-[PNA] \S)/m;

/** Whether a text is the output of `iptables-save` or `iptables -S`. */
export function isIptables(text: string): boolean {
  return start.test(text.slice(0, 4000));
}

/** Something to say about a line of the editor. */
export interface LineNote {
  line: number;
  text: string;
  /** The rule should have an effect and has none, as opposed to being left out on purpose. */
  warning: boolean;
}

const reasons: Record<ImportedPolicy["skipped"][number]["reason"], string> = {
  state: "not about new connections",
  interface: "other interface",
  family: "other address family",
  effect: "does not decide",
  unreachable: "never reached",
};

/** What the analysis says about each line. A rule can be in the policy more than once. */
export function lineNotes(imported: ImportedPolicy, report: Report): LineNote[] {
  const used = new Set<number>();
  const unused = new Set<number>();
  report.rules.forEach((rule, i) => {
    const line = imported.lines[i];
    if (line !== undefined) (rule.status === "unreachable" ? unused : used).add(line);
  });
  return [
    ...imported.skipped.map(({ line, reason }) => ({
      line,
      text: reasons[reason],
      warning: reason === "unreachable",
    })),
    ...[...unused]
      .filter((line) => !used.has(line))
      .map((line) => ({ line, text: "never used here", warning: true })),
  ];
}
