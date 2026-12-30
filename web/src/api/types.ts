/** Responses of the API. `api/openapi.yaml` is the contract; `api-tests` checks the server against it. */

export type Action = "allow" | "deny";
export type Family = "ipv4" | "ipv6";
export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type FindingClass = "violation" | "defect" | "risk" | "observation";
export type RuleStatus = "effective" | "unreachable" | "redundant" | "inconclusive";

export interface Packet {
  protocol: string;
  source: string;
  sourcePort: number | null;
  destination: string;
  destinationPort: number | null;
}

export interface Evidence {
  packet: Packet;
  action: Action;
  /** `null` when the default action decides. */
  decidedBy: string | null;
}

export interface Finding {
  code: string;
  class: FindingClass;
  severity: Severity;
  title: string;
  explanation: string;
  remediation: string;
  rules: string[];
  subject: string | null;
  evidence: Evidence | null;
}

export interface InvariantResult {
  id: string;
  description: string;
  expect: Action;
  severity: Severity;
  status: "holds" | "violated" | "inconclusive";
  evidence: Evidence | null;
}

export interface QueryResult {
  id: string;
  description: string;
  result: "allowed" | "denied" | "mixed" | "inconclusive";
  allowedExample: Packet | null;
  deniedExample: Packet | null;
}

export interface RuleResult {
  id: string;
  description: string;
  action: Action;
  /** The rule has further conditions, so it may or may not apply. */
  conditional: boolean;
  status: RuleStatus;
}

export interface Report {
  engineVersion: string;
  schemaVersion: number;
  policyName: string;
  policyDescription: string;
  /** The rules also decide traffic that the policy leaves out. */
  partial: boolean;
  families: Family[];
  defaultAction: Action;
  complete: boolean;
  inconclusive: string[];
  findings: Finding[];
  invariants: InvariantResult[];
  queries: QueryResult[];
  rules: RuleResult[];
  work: { used: number; limit: number };
}

export interface Analysis {
  id: string | null;
  createdAt: string | null;
  expiresAt: string | null;
  report: Report;
}

export type RuleFormat =
  "iptables" | "nftables" | "aws-security-groups" | "ufw" | "firewalld" | "azure-nsg";

/** The rules for one chain, hook or direction as a policy document. */
export interface ImportedPolicy {
  format: RuleFormat;
  family: Family;
  /** The families to choose from. */
  families: Family[];
  chain: string;
  chains: string[];
  /** Empty for an interface that no rule names. */
  inInterface: string;
  outInterface: string;
  interfaces: string[];
  /** The identifiers of the AWS security groups that were read. Empty for other formats. */
  groups: string[];
  availableGroups: { id: string; name: string }[];
  policy: { rules: { id: string }[] };
  /** The line of each rule of the policy. */
  lines: number[];
  skipped: { line: number; reason: "state" | "interface" | "family" | "effect" | "unreachable" }[];
}

export interface Issue {
  kind: "syntax" | "schema" | "semantic";
  code: string;
  message: string;
  path: string;
  line: number | null;
  column: number | null;
}

export interface Validation {
  valid: boolean;
  issues: Issue[];
}

export interface ComparedPolicy {
  name: string;
  description: string;
  /** The rules also decide traffic that the policy leaves out. */
  partial: boolean;
  rules: number;
}

export interface Decision {
  action: Action;
  /** `null` when the default action decides. */
  decidedBy: string | null;
  description: string;
}

/** A packet that two versions decide differently. */
export interface Change {
  packet: Packet;
  /** Whether it happens whichever conditional rules apply. */
  certain: boolean;
  before: Decision;
  after: Decision;
}

export interface Comparison {
  engineVersion: string;
  schemaVersion: number;
  families: Family[];
  before: ComparedPolicy;
  after: ComparedPolicy;
  complete: boolean;
  changes: Change[];
  work: { used: number; limit: number };
}

export interface Version {
  engineVersion: string;
  schemaVersion: number;
  lean: string;
  limits: {
    documentBytes: number;
    comparisonBytes: number;
    rules: number;
    zones: number;
    invariants: number;
    queries: number;
    work: number;
  };
  storage: { enabled: boolean; retentionHours: number | null };
}

export interface SuiteResult {
  passed: boolean;
  complete: boolean;
  checks: {
    id: string;
    kind: "invariant" | "query" | "comparison";
    expected: string;
    actual: string;
    status: "passed" | "failed" | "inconclusive";
  }[];
  report: Report;
  comparison: Comparison | null;
}
