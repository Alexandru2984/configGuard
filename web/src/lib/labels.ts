import type { Family, FindingClass, Packet, Severity } from "../api/types";

export const severities: Severity[] = ["critical", "high", "medium", "low", "info"];

export const severityLabel: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

export const classes: FindingClass[] = ["violation", "defect", "risk", "observation"];

export const classLabel: Record<FindingClass, string> = {
  violation: "Violated invariants",
  defect: "Rules that never take effect",
  risk: "Possible risks",
  observation: "Observations",
};

export const familyLabel: Record<Family, string> = { ipv4: "IPv4", ipv6: "IPv6" };

/** An IPv6 address needs brackets before a port, as in a URL. */
export function endpoint(address: string, port: number | null): string {
  if (port === null) return address;
  return address.includes(":") ? `[${address}]:${port}` : `${address}:${port}`;
}

export function describePacket(p: Packet): string {
  return `${p.protocol} from ${endpoint(p.source, p.sourcePort)} to ${endpoint(p.destination, p.destinationPort)}`;
}

export function plural(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`;
}

/** "rule 1", "rules 1 and 3", "rules 1, 3, 4 and others" */
export function ruleNumbers(positions: number[], shown = 3): string {
  const items = positions.slice(0, shown).map(String);
  if (positions.length > shown) items.push("others");
  const last = items.pop() ?? "";
  const list = items.length > 0 ? `${items.join(", ")} and ${last}` : last;
  return `${positions.length === 1 ? "rule" : "rules"} ${list}`;
}
