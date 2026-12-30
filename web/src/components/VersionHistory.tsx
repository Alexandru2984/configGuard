import { useEffect, useRef, useState } from "react";
import { asApiError, compare, validate } from "../api/client";
import type { Comparison } from "../api/types";
import { downloadJson } from "../lib/download";
import { type LocalVersion, readHistory, writeHistory } from "../lib/history";
import type { PolicyDocument } from "../lib/policy";
import { ComparisonView } from "./ComparisonView";

function structuralDiff(before: string, after: string) {
  const a = JSON.parse(before) as PolicyDocument;
  const b = JSON.parse(after) as PolicyDocument;
  const old = new Map(a.rules.map((r, i) => [r.id, { r, i }]));
  const next = new Map(b.rules.map((r, i) => [r.id, { r, i }]));
  const changedFields = (first: object, second: object) => {
    const left = first as Record<string, unknown>;
    const right = second as Record<string, unknown>;
    return [...new Set([...Object.keys(left), ...Object.keys(right)])].filter(
      (key) => JSON.stringify(left[key]) !== JSON.stringify(right[key]),
    );
  };
  return {
    added: b.rules.filter((r) => !old.has(r.id)).map((r) => r.id),
    removed: a.rules.filter((r) => !next.has(r.id)).map((r) => r.id),
    changed: b.rules
      .filter((r) => old.has(r.id) && changedFields(old.get(r.id)?.r ?? {}, r).length > 0)
      .map((r) => `${r.id} (${changedFields(old.get(r.id)?.r ?? {}, r).join(", ")})`),
    moved: b.rules
      .filter((r, i) => old.has(r.id) && old.get(r.id)?.i !== i)
      .map(
        (r, i) =>
          `${r.id} (was ${(old.get(r.id)?.i ?? 0) + 1}; now ${(next.get(r.id)?.i ?? i) + 1})`,
      ),
    "Policy fields": changedFields(a, b).filter((key) => key !== "rules"),
  };
}
export function VersionHistory({
  document,
  name,
  onLoad,
}: {
  document: string;
  name: string;
  onLoad: (text: string) => void;
}) {
  const [versions, setVersions] = useState<LocalVersion[]>([]);
  const [label, setLabel] = useState("");
  const [baseline, setBaseline] = useState("");
  const [candidate, setCandidate] = useState("current");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{
    comparison: Comparison;
    diff: ReturnType<typeof structuralDiff>;
  } | null>(null);
  const controller = useRef<AbortController | null>(null);
  useEffect(() => {
    try {
      setVersions(readHistory());
    } catch (e) {
      setError(e instanceof Error ? e.message : "Local history unavailable");
    }
    return () => controller.current?.abort();
  }, []);
  const lastDocument = useRef(document);
  useEffect(() => {
    if (lastDocument.current === document) return;
    lastDocument.current = document;
    setResult(null);
    controller.current?.abort();
    setBusy(false);
  }, [document]);
  function change(update: (current: LocalVersion[]) => LocalVersion[]) {
    try {
      const next = update(readHistory());
      writeHistory(next);
      setVersions(next);
      setError(null);
      return true;
    } catch (e) {
      setError(e instanceof Error ? e.message : "Browser storage unavailable");
      return false;
    }
  }
  async function save() {
    const active = new AbortController();
    controller.current = active;
    setBusy(true);
    setError(null);
    try {
      const response = await validate(document, active.signal);
      if (active.signal.aborted) return;
      if (!response.valid) {
        setError("Validate and correct the policy before saving a version.");
        return;
      }
      const version = {
        id: crypto.randomUUID(),
        label: label.trim() || name || "Untitled policy",
        createdAt: new Date().toISOString(),
        document,
      };
      if (change((current) => [version, ...current])) setLabel("");
    } catch (e) {
      if (!active.signal.aborted) setError(asApiError(e).message);
    } finally {
      if (!active.signal.aborted) setBusy(false);
    }
  }
  async function run() {
    const before = versions.find((v) => v.id === baseline)?.document;
    const after =
      candidate === "current" ? document : versions.find((v) => v.id === candidate)?.document;
    if (!before || !after) return;
    const active = new AbortController();
    controller.current = active;
    setBusy(true);
    setResult(null);
    setError(null);
    try {
      const comparison = await compare(before, after, active.signal);
      if (!active.signal.aborted) setResult({ comparison, diff: structuralDiff(before, after) });
    } catch (e) {
      if (!active.signal.aborted) setError(asApiError(e).message);
    } finally {
      if (!active.signal.aborted) setBusy(false);
    }
  }
  return (
    <section className="workspace-panel space-y-4" aria-label="Local version history">
      <h2 className="text-xl font-bold">Local policy versions</h2>
      <p className="text-sm text-soft">
        Save a version explicitly in this browser profile. Policies may contain sensitive addresses.
        Browser storage is not encrypted by ConfigGuard. Export or delete versions when finished (up
        to 20 versions, 2 MiB total).
      </p>
      <div className="flex flex-wrap items-end gap-2">
        <label className="field-label min-w-0 flex-1">
          Version label
          <input
            className="field"
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            placeholder={name}
            maxLength={120}
          />
        </label>
        <button type="button" className="button button-primary" disabled={busy} onClick={save}>
          Save local version
        </button>
      </div>
      {error && (
        <p role="alert" className="text-sm text-deny">
          {error}
        </p>
      )}
      {versions.length === 0 ? (
        <p className="text-sm text-soft">No saved versions in this browser.</p>
      ) : (
        <ul className="divide-y divide-line">
          {versions.map((v) => (
            <li key={v.id} className="flex flex-wrap items-center gap-2 py-3">
              <div className="mr-auto min-w-0">
                <p className="font-semibold [overflow-wrap:anywhere]">{v.label}</p>
                <p className="text-xs text-soft">{new Date(v.createdAt).toLocaleString()}</p>
              </div>
              <button
                type="button"
                className="button"
                disabled={busy}
                onClick={() => onLoad(v.document)}
              >
                Load
              </button>
              <button
                type="button"
                className="button"
                onClick={() => downloadJson(v.label, JSON.parse(v.document))}
              >
                Export
              </button>
              <button
                type="button"
                className="button text-deny"
                disabled={busy}
                onClick={() => {
                  if (change((current) => current.filter((x) => x.id !== v.id))) {
                    if (baseline === v.id) setBaseline("");
                    if (candidate === v.id) setCandidate("current");
                    setResult(null);
                  }
                }}
              >
                Delete
              </button>
            </li>
          ))}
        </ul>
      )}
      {versions.length > 0 && (
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="field-label">
            Baseline
            <select
              className="field"
              disabled={busy}
              value={baseline}
              onChange={(e) => {
                setBaseline(e.target.value);
                setResult(null);
              }}
            >
              <option value="">Choose version</option>
              {versions.map((v) => (
                <option key={v.id} value={v.id}>
                  {v.label}
                </option>
              ))}
            </select>
          </label>
          <label className="field-label">
            Candidate
            <select
              className="field"
              disabled={busy}
              value={candidate}
              onChange={(e) => {
                setCandidate(e.target.value);
                setResult(null);
              }}
            >
              <option value="current">Current editor</option>
              {versions.map((v) => (
                <option key={v.id} value={v.id}>
                  {v.label}
                </option>
              ))}
            </select>
          </label>
          <button
            type="button"
            className="button button-primary justify-self-start"
            disabled={!baseline || baseline === candidate || busy}
            onClick={run}
          >
            {busy ? "Working…" : "Compare versions"}
          </button>
        </div>
      )}
      {result && (
        <div className="space-y-4">
          <h3 className="font-bold">Rule document changes</h3>
          <dl className="grid gap-2 sm:grid-cols-2">
            {Object.entries(result.diff).map(([key, ids]) => (
              <div key={key} className="rounded border border-line p-2">
                <dt className="text-sm font-bold capitalize">
                  {key} · {ids.length}
                </dt>
                <dd className="text-sm text-soft [overflow-wrap:anywhere]">
                  {ids.join(", ") || "None"}
                </dd>
              </div>
            ))}
          </dl>
          <ComparisonView comparison={result.comparison} />
        </div>
      )}
    </section>
  );
}
