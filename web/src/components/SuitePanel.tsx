import { useEffect, useRef, useState } from "react";
import { asApiError, checkSuite } from "../api/client";
import type { SuiteResult } from "../api/types";
import { downloadJson } from "../lib/download";
import { type LocalVersion, readHistory } from "../lib/history";
import type { PolicyDocument } from "../lib/policy";
import { ComparisonView } from "./ComparisonView";
import { Failure } from "./Failure";
import { ReportView } from "./ReportView";

export function SuitePanel({ policy }: { policy: PolicyDocument }) {
  const [expectations, setExpectations] = useState(new Map<string, string>());
  const [versions, setVersions] = useState<LocalVersion[]>([]);
  const [baseline, setBaseline] = useState("");
  const [mode, setMode] = useState("equivalent");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<ReturnType<typeof asApiError> | null>(null);
  const [result, setResult] = useState<SuiteResult | null>(null);
  const controller = useRef<AbortController | null>(null);
  useEffect(() => {
    try {
      setVersions(readHistory());
    } catch (error) {
      setError(asApiError(error));
    }
    return () => controller.current?.abort();
  }, []);
  const checks = (policy.queries ?? [])
    .filter((q) => expectations.get(q.id))
    .map((q) => ({ id: q.id, expect: expectations.get(q.id) }));
  const selected = versions.find((v) => v.id === baseline);
  const suite = {
    schemaVersion: 1,
    policy,
    checks,
    ...(selected ? { baseline: JSON.parse(selected.document), comparison: mode } : {}),
  };
  const ready = checks.length > 0 || (policy.invariants ?? []).length > 0 || !!selected;
  function reset() {
    controller.current?.abort();
    setPending(false);
    setError(null);
    setResult(null);
  }
  async function run() {
    reset();
    const active = new AbortController();
    controller.current = active;
    setPending(true);
    try {
      const result = await checkSuite(JSON.stringify(suite), active.signal);
      if (!active.signal.aborted) setResult(result);
    } catch (e) {
      if (!active.signal.aborted) setError(asApiError(e));
    } finally {
      if (!active.signal.aborted) setPending(false);
    }
  }
  return (
    <section className="workspace-panel space-y-4" aria-label="Policy regression suite">
      <h2 className="text-xl font-bold">Firewall test suite</h2>
      <p className="text-sm text-soft">
        Every declared invariant must hold. Choose expected results for queries and optionally
        compare against a saved baseline. The native CLI and this workspace use the same test suite.
        An incomplete check cannot pass.
      </p>
      {policy.partial && (
        <p className="rounded border border-warn bg-warn-tint p-3 text-sm text-warn">
          This imported policy covers only its declared traffic scope. A passing suite applies to
          that scope.
        </p>
      )}
      <p className="text-sm">
        {(policy.invariants ?? []).length} invariant checks · {(policy.queries ?? []).length}{" "}
        available traffic queries
      </p>
      {(policy.queries ?? []).map((q) => (
        <label key={q.id} className="field-label">
          {q.id}
          <select
            className="field"
            value={expectations.get(q.id) ?? ""}
            onChange={(e) => {
              reset();
              setExpectations(new Map(expectations).set(q.id, e.target.value));
            }}
          >
            <option value="">Do not require a query outcome</option>
            <option value="allowed">All matching traffic allowed</option>
            <option value="denied">All matching traffic denied</option>
            <option value="mixed">Both allowed and denied examples</option>
          </select>
        </label>
      ))}
      <div className="grid gap-3 sm:grid-cols-2">
        <label className="field-label">
          Comparison baseline
          <select
            className="field"
            value={baseline}
            onChange={(e) => {
              reset();
              setBaseline(e.target.value);
            }}
          >
            <option value="">No comparison gate</option>
            {versions.map((v) => (
              <option key={v.id} value={v.id}>
                {v.label}
              </option>
            ))}
          </select>
        </label>
        {selected && (
          <label className="field-label">
            Comparison requirement
            <select
              className="field"
              value={mode}
              onChange={(e) => {
                reset();
                setMode(e.target.value);
              }}
            >
              <option value="equivalent">Equivalent packet decisions</option>
              <option value="no-new-allows">No newly allowed traffic</option>
            </select>
          </label>
        )}
      </div>
      {!ready && (
        <p className="text-sm text-soft">
          Add an invariant or query in the editor, or save a baseline in version history.
        </p>
      )}
      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          className="button button-primary"
          disabled={!ready || pending}
          onClick={run}
        >
          {pending ? "Running suite…" : "Run suite"}
        </button>
        <button
          type="button"
          className="button"
          disabled={!ready}
          onClick={() => downloadJson("test-suite", suite)}
        >
          Export suite JSON
        </button>
        {pending && (
          <button type="button" className="button" onClick={reset}>
            Cancel
          </button>
        )}
      </div>
      {error && <Failure error={error} />}
      {result && (
        <div className="space-y-4">
          <p
            role="status"
            className={`text-xl font-bold ${result.passed ? "text-allow" : "text-deny"}`}
          >
            {result.passed ? "Suite passed" : result.complete ? "Suite failed" : "Suite incomplete"}
          </p>
          <ul className="divide-y divide-line">
            {result.checks.map((c) => (
              <li className="flex flex-wrap gap-3 py-2 text-sm" key={`${c.kind}/${c.id}`}>
                <strong className={c.status === "passed" ? "text-allow" : "text-warn"}>
                  {c.status}
                </strong>
                <code>{c.id}</code>
                <span>
                  Expected {c.expected}; actual {c.actual}
                </span>
              </li>
            ))}
          </ul>
          <ReportView report={result.report} />
          {result.comparison && <ComparisonView comparison={result.comparison} />}
        </div>
      )}
    </section>
  );
}
