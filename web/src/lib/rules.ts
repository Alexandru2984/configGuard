import type { ImportedPolicy, Report, RuleFormat } from "../api/types";

/** Text that only occurs in rules of this format. */
const signs: [RuleFormat, RegExp][] = [
  ["iptables", /^(?:\*(?:filter|nat|mangle|raw|security)\s*$|(?:\[\d+:\d+\] )?-[PNA] \S)/m],
  [
    "nftables",
    /^(?:#!\S*\/nft\b|flush ruleset|\s*table (?:(?:inet|ip6?|arp|bridge|netdev) )?\S+ \{)/m,
  ],
  ["aws-security-groups", /^\s*\{\s*"SecurityGroups"\s*:/],
  ["ufw", /^Status:\s*(?:active|inactive)\s*$/m],
  ["firewalld", /^\s*target:\s*\S+/m],
  ["azure-nsg", /"(?:defaultSecurityRules|securityRules)"\s*:/],
];

/** The part of a document that is enough to recognize its format. */
export const SIGN_LENGTH = 4000;

/** Which firewall wrote a text. Everything else is taken for a policy document. */
export function ruleFormat(text: string): RuleFormat | null {
  const start = text.slice(0, SIGN_LENGTH);
  return signs.find(([, sign]) => sign.test(start))?.[0] ?? null;
}

const awsDirections = new Map([
  ["input", "inbound"],
  ["output", "outbound"],
]);

/** The chain, hook or direction that stands for the same traffic in another format. */
export function chainIn(format: RuleFormat, chain: string): string {
  const name = chain.toLowerCase();
  if (format === "aws-security-groups" || format === "azure-nsg")
    return awsDirections.get(name) ?? name;
  const hook = [...awsDirections].find(([, direction]) => direction === name)?.[0] ?? name;
  return format === "iptables" ? hook.toUpperCase() : hook;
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
  // Security groups have no order, so no rule comes too late.
  const useless =
    imported.format === "aws-security-groups" ? "covered by other rules" : "never used here";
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
      .map((line) => ({ line, text: useless, warning: true })),
  ];
}
