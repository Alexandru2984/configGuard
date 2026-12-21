import type { FindingClass, Packet, Severity } from "../api/types";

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

export function endpoint(address: string, port: number | null): string {
  return port === null ? address : `${address}:${port}`;
}

export function describePacket(p: Packet): string {
  return `${p.protocol} from ${endpoint(p.source, p.sourcePort)} to ${endpoint(p.destination, p.destinationPort)}`;
}

export function plural(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`;
}
