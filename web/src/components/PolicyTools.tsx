import { type FormEvent, useEffect, useRef, useState } from "react";
import { analyze, asApiError, compare } from "../api/client";
import type { InvariantResult, QueryResult, Report } from "../api/types";
import { downloadJson } from "../lib/download";
import { Failure } from "./Failure";
import { PacketLine } from "./PacketLine";

type Check = { id: string; [key: string]: unknown };
type Policy = Record<string, unknown> & {
  rules: Check[];
  invariants?: Check[];
  queries?: Check[];
};

// The document comes from a successful server analysis, including a converted import if applicable.
function policyOf(document: string): Policy | null {
  try {
    const value = JSON.parse(document);
    if (value?.schemaVersion === 1 && Array.isArray(value.rules)) return value;
  } catch {
    return null;
  }
  return null;
}

const serialize = (policy: Policy) => `${JSON.stringify(policy, null, 2)}\n`;

interface Props {
  document: string;
  report: Report;
  onApply: (document: string) => void;
}

export function PolicyTools({ document, report, onApply }: Props) {
  const policy = policyOf(document);
  if (!policy) return null;
  const useless = new Set(
    report.rules
      .filter((rule) => rule.status === "unreachable" || rule.status === "redundant")
      .map((rule) => rule.id),
  );
  const canClean =
    report.complete &&
    !report.partial &&
    report.rules.every((rule) => !rule.conditional) &&
    useless.size > 0;
  return (
    <div className="space-y-3">
      <TrafficLab policy={policy} partial={report.partial} onApply={onApply} />
      {canClean && (
        <Cleanup policy={policy} original={document} useless={useless} onApply={onApply} />
      )}
    </div>
  );
}

type Probe = {
  check: Check;
  field: "queries" | "invariants";
  result: QueryResult | InvariantResult;
  finding: string | null;
};

function TrafficLab({
  policy,
  partial,
  onApply,
}: {
  policy: Policy;
  partial: boolean;
  onApply: Props["onApply"];
}) {
  const [protocol, setProtocol] = useState("tcp");
  const [pending, setPending] = useState(false);
  const [probe, setProbe] = useState<Probe | null>(null);
  const [error, setError] = useState<ReturnType<typeof asApiError> | null>(null);
  const running = useRef<AbortController | null>(null);
  useEffect(() => () => running.current?.abort(), []);

  function reset() {
    running.current?.abort();
    setPending(false);
    setProbe(null);
    setError(null);
  }

  async function run(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    reset();
    const fields = new FormData(event.currentTarget);
    const mode = String(fields.get("mode"));
    const field = mode === "query" ? "queries" : "invariants";
    const ids = new Set(
      [...(policy.queries ?? []), ...(policy.invariants ?? [])].map((check) => check.id),
    );
    let number = 1;
    while (ids.has(`traffic-check-${number}`)) number++;
    const check: Check = {
      id: `traffic-check-${number}`,
      protocol,
      source: String(fields.get("source")).trim(),
      destination: String(fields.get("destination")).trim(),
    };
    if (protocol === "tcp" || protocol === "udp") {
      for (const key of ["sourcePorts", "destinationPorts"]) {
        const value = String(fields.get(key) ?? "").trim();
        if (value) check[key] = /^\d{1,5}$/.test(value) ? Number(value) : value;
      }
    }
    if (mode !== "query") check.expect = mode;
    const controller = new AbortController();
    running.current = controller;
    setPending(true);
    try {
      const test: Policy = { ...policy, queries: [], invariants: [], [field]: [check] };
      const { report } = await analyze(JSON.stringify(test), false, controller.signal);
      if (controller.signal.aborted) return;
      const result = report[field].find((item) => item.id === check.id);
      if (!result) throw new Error("Missing traffic check");
      const finding =
        report.findings.find((item) => item.subject === check.id)?.explanation ?? null;
      setProbe({ check, field, result, finding });
    } catch (error) {
      if (!controller.signal.aborted) setError(asApiError(error));
    } finally {
      if (!controller.signal.aborted) setPending(false);
    }
  }

  return (
    <details className="tool-panel">
      <summary className="font-bold">Traffic lab</summary>
      <p className="mt-2 text-sm text-soft">
        Explore reachability or check an allow/deny requirement against the analyzed policy.
      </p>
      {partial && (
        <p className="mt-2 text-sm text-warn">
          Checks are limited to the traffic scope of this policy.
        </p>
      )}
      <form className="mt-4 grid gap-3 sm:grid-cols-2" onSubmit={run} onChange={reset}>
        <label className="field-label">
          Source address, CIDR or zone:NAME
          <input className="field" name="source" defaultValue="any" required maxLength={128} />
        </label>
        <label className="field-label">
          Destination address, CIDR or zone:NAME
          <input className="field" name="destination" defaultValue="any" required maxLength={128} />
        </label>
        <label className="field-label">
          Protocol
          <select
            className="field"
            value={protocol}
            onChange={(event) => setProtocol(event.target.value)}
          >
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
            <option value="icmp">ICMP</option>
            <option value="icmpv6">ICMPv6</option>
            <option value="any">Any protocol</option>
          </select>
        </label>
        <label className="field-label">
          Check
          <select className="field" name="mode">
            <option value="query">Explore reachability</option>
            <option value="allow">Must be allowed</option>
            <option value="deny">Must be denied</option>
          </select>
        </label>
        {(protocol === "tcp" || protocol === "udp") && (
          <>
            <label className="field-label">
              Source port or range
              <input className="field" name="sourcePorts" placeholder="Any" maxLength={32} />
            </label>
            <label className="field-label">
              Destination port or range
              <input className="field" name="destinationPorts" defaultValue="443" maxLength={32} />
            </label>
          </>
        )}
        <div className="flex flex-wrap items-center gap-3 sm:col-span-2">
          <button type="submit" className="button button-primary" disabled={pending}>
            {pending ? "Checking…" : "Check traffic"}
          </button>
          {pending && (
            <button type="button" className="button" onClick={reset}>
              Cancel check
            </button>
          )}
          <span className="text-xs text-soft">Uses the Lean engine. Report is not saved.</span>
        </div>
      </form>
      {error && (
        <div className="mt-3">
          <Failure error={error} />
        </div>
      )}
      {probe && (
        <div className="mt-4 grid gap-2 rounded-lg border border-line bg-page p-4" role="status">
          <p className="font-bold">
            Result: {"result" in probe.result ? probe.result.result : probe.result.status}
          </p>
          {probe.finding && <p className="text-sm">{probe.finding}</p>}
          {"result" in probe.result ? (
            <>
              {probe.result.allowedExample && (
                <div className="text-allow">
                  <p className="text-xs font-bold">Allowed example</p>
                  <PacketLine packet={probe.result.allowedExample} />
                </div>
              )}
              {probe.result.deniedExample && (
                <div className="text-deny">
                  <p className="text-xs font-bold">Denied example</p>
                  <PacketLine packet={probe.result.deniedExample} />
                </div>
              )}
            </>
          ) : (
            probe.result.evidence && <PacketLine packet={probe.result.evidence.packet} />
          )}
          {(policy[probe.field]?.length ?? 0) < (probe.field === "queries" ? 32 : 64) && (
            <button
              type="button"
              className="button justify-self-start"
              onClick={() =>
                onApply(
                  serialize({
                    ...policy,
                    [probe.field]: [...(policy[probe.field] ?? []), probe.check],
                  }),
                )
              }
            >
              Add check to policy
            </button>
          )}
        </div>
      )}
    </details>
  );
}

function Cleanup({
  policy,
  original,
  useless,
  onApply,
}: {
  policy: Policy;
  original: string;
  useless: Set<string>;
  onApply: Props["onApply"];
}) {
  const [verified, setVerified] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const running = useRef<AbortController | null>(null);
  useEffect(() => () => running.current?.abort(), []);
  const candidate = { ...policy, rules: policy.rules.filter((rule) => !useless.has(rule.id)) };

  async function verify() {
    const controller = new AbortController();
    running.current = controller;
    setPending(true);
    setError(null);
    try {
      const result = await compare(original, JSON.stringify(candidate), controller.signal);
      if (controller.signal.aborted) return;
      if (result.complete && result.changes.length === 0) setVerified(true);
      else setError("Equivalence could not be established. Keep the original policy.");
    } catch (error) {
      if (!controller.signal.aborted) setError(asApiError(error).message);
    } finally {
      if (!controller.signal.aborted) setPending(false);
    }
  }

  return (
    <details className="tool-panel">
      <summary className="font-bold">Verified rule cleanup</summary>
      <p className="mt-2 text-sm text-soft">
        Remove {useless.size} unused or redundant rules from the policy document. Check that the
        resulting policy treats every modeled packet alike before exporting it.
      </p>
      {verified ? (
        <div className="mt-3 space-y-3">
          <p role="status" className="font-semibold text-allow">
            Complete comparison: no packet decision changes.
          </p>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              className="button"
              onClick={() => downloadJson("cleaned-policy", candidate)}
            >
              Download cleaned policy
            </button>
            <button
              type="button"
              className="button button-primary"
              onClick={() => onApply(serialize(candidate))}
            >
              Edit cleaned policy
            </button>
          </div>
        </div>
      ) : (
        <button type="button" className="button mt-3" disabled={pending} onClick={verify}>
          {pending ? "Comparing…" : "Verify cleanup"}
        </button>
      )}
      {error && (
        <p role="alert" className="mt-3 text-sm text-deny">
          {error}
        </p>
      )}
    </details>
  );
}
