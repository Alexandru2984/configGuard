import type { Action, Family, Severity } from "../api/types";

export type Values<T extends string | number> = T | T[];
export interface Matcher {
  protocol: Values<string | number>;
  source: Values<string>;
  destination: Values<string>;
  sourcePorts?: Values<string | number>;
  destinationPorts?: Values<string | number>;
}
export interface Query extends Matcher {
  id: string;
  description?: string;
}
export interface Rule extends Query {
  action: Action;
  priority?: number;
  conditional?: boolean;
  condition?: string;
}
export interface Invariant extends Query {
  expect: Action;
  severity?: Exclude<Severity, "info">;
}
export interface Zone {
  name: string;
  trust: "trusted" | "restricted" | "untrusted";
  addresses: Values<string>;
}
export interface PolicyDocument {
  schemaVersion: 1;
  name: string;
  description?: string;
  families?: Family | Family[];
  partial?: boolean;
  defaultAction: Action;
  rules: Rule[];
  zones?: Zone[];
  invariants?: Invariant[];
  queries?: Query[];
}

export const MAX_DOCUMENT_BYTES = 262144;
export function serialize(p: PolicyDocument): string {
  const pretty = `${JSON.stringify(p, null, 2)}\n`;
  return new TextEncoder().encode(pretty).length <= MAX_DOCUMENT_BYTES ? pretty : JSON.stringify(p);
}
export function emptyPolicy(): PolicyDocument {
  return {
    schemaVersion: 1,
    name: "My policy",
    families: ["ipv4"],
    defaultAction: "deny",
    rules: [],
    zones: [],
    invariants: [],
    queries: [],
  };
}

/** Call only with a document already validated by Lean (or a checked project template). */
export function fromValidated(text: string): PolicyDocument {
  const policy = JSON.parse(text) as PolicyDocument;
  // Convert explicit priorities to their equivalent evaluation order before allowing reordering.
  if (policy.rules.some((rule) => rule.priority !== undefined)) {
    policy.rules = policy.rules
      .sort((a, b) => (a.priority ?? 0) - (b.priority ?? 0))
      .map((rule) => {
        const copy = { ...rule };
        delete copy.priority;
        return copy;
      });
  }
  return {
    ...policy,
    zones: policy.zones ?? [],
    invariants: policy.invariants ?? [],
    queries: policy.queries ?? [],
  };
}

export function valuesText(value: Values<string | number> | undefined): string {
  if (value === undefined) return "";
  return Array.isArray(value) ? value.join(", ") : String(value);
}
export function strings(text: string): Values<string> {
  const items = text.split(",").map((item) => item.trim());
  return items.length === 1 ? (items[0] ?? "") : items;
}
export function numbers(text: string): Values<string | number> {
  const items = text
    .split(",")
    .map((item) => item.trim())
    .map((item) => (/^\d{1,5}$/.test(item) ? Number(item) : item));
  return items.length === 1 ? (items[0] ?? "") : items;
}
export function uniqueId(prefix: string, ids: string[]): string {
  let n = 1;
  const seen = new Set(ids);
  while (seen.has(`${prefix}-${n}`)) n++;
  return `${prefix}-${n}`;
}
export const defaultMatcher: Matcher = { protocol: "tcp", source: "any", destination: "any" };

let draft: string | null = null;
export function sendToStudio(document: string) {
  draft = document;
}
export function peekStudioDraft() {
  return draft;
}
export function clearStudioDraft() {
  draft = null;
}
