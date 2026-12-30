import { useEffect, useRef, useState } from "react";
import { ApiError, analyze, asApiError, importRules, validate } from "../api/client";
import type { Report } from "../api/types";
import { Failure } from "../components/Failure";
import { OpenFile } from "../components/OpenFile";
import { PolicyForm } from "../components/PolicyForm";
import { ReportView } from "../components/ReportView";
import { SuitePanel } from "../components/SuitePanel";
import { Topology } from "../components/Topology";
import { VersionHistory } from "../components/VersionHistory";
import { downloadJson } from "../lib/download";
import {
  clearStudioDraft,
  emptyPolicy,
  fromValidated,
  MAX_DOCUMENT_BYTES,
  type PolicyDocument,
  peekStudioDraft,
  serialize,
} from "../lib/policy";
import { ruleFormat } from "../lib/rules";
import { templates } from "../lib/templates";

type Tab = "edit" | "topology" | "history" | "suite";
export default function Studio() {
  const [policy, setPolicy] = useState<PolicyDocument>(() => {
    const draft = peekStudioDraft();
    return draft
      ? fromValidated(draft)
      : fromValidated(templates[0]?.text ?? serialize(emptyPolicy()));
  });
  const [tab, setTab] = useState<Tab>("edit");
  const [raw, setRaw] = useState("");
  const [error, setError] = useState<ApiError | null>(null);
  const [pending, setPending] = useState(false);
  const [verified, setVerified] = useState(false);
  const [report, setReport] = useState<Report | null>(null);
  const running = useRef<AbortController | null>(null);
  const document = serialize(policy);
  const size = new TextEncoder().encode(document).length;
  useEffect(() => {
    clearStudioDraft();
    return () => running.current?.abort();
  }, []);
  function change(next: PolicyDocument) {
    running.current?.abort();
    setPolicy(next);
    setPending(false);
    setError(null);
    setVerified(false);
    setReport(null);
  }
  async function load(text: string) {
    running.current?.abort();
    const controller = new AbortController();
    running.current = controller;
    setPending(true);
    setError(null);
    try {
      if (new TextEncoder().encode(text).length > MAX_DOCUMENT_BYTES)
        throw new ApiError("document_too_large", "The policy exceeds the document size limit.");
      const format = ruleFormat(text);
      const converted = format
        ? JSON.stringify(
            (await importRules(format, JSON.stringify({ text }), controller.signal)).policy,
          )
        : text;
      if (controller.signal.aborted) return;
      const checked = await validate(converted, controller.signal);
      if (controller.signal.aborted) return;
      if (!checked.valid)
        throw new ApiError(
          "invalid_policy",
          "Correct the policy before loading it into the editor.",
          checked.issues,
        );
      const next = fromValidated(converted);
      if (new TextEncoder().encode(serialize(next)).length > MAX_DOCUMENT_BYTES)
        throw new ApiError(
          "document_too_large",
          "The normalized policy exceeds the document size limit.",
        );
      change(next);
      setRaw("");
      setTab("edit");
      setVerified(true);
    } catch (error) {
      if (!controller.signal.aborted) setError(asApiError(error));
    } finally {
      if (!controller.signal.aborted) setPending(false);
    }
  }
  async function run(onlyValidate: boolean) {
    running.current?.abort();
    const controller = new AbortController();
    running.current = controller;
    setPending(true);
    setError(null);
    setVerified(false);
    setReport(null);
    try {
      if (size > MAX_DOCUMENT_BYTES)
        throw new ApiError("document_too_large", "The policy exceeds the document size limit.");
      if (onlyValidate) {
        const result = await validate(document, controller.signal);
        if (!result.valid)
          throw new ApiError("invalid_policy", "The policy has errors.", result.issues);
      } else {
        const result = await analyze(document, false, controller.signal);
        if (!controller.signal.aborted) setReport(result.report);
      }
      if (!controller.signal.aborted) setVerified(true);
    } catch (error) {
      if (!controller.signal.aborted) setError(asApiError(error));
    } finally {
      if (!controller.signal.aborted) setPending(false);
    }
  }
  return (
    <div className="mx-auto w-full max-w-[90rem] px-3 py-6 sm:px-6 space-y-5">
      <header className="flex flex-wrap items-end gap-3">
        <div className="mr-auto min-w-0">
          <h1 className="text-3xl font-bold">Policy studio</h1>
          <p className="mt-1 text-sm text-soft">
            Author firewall policies, explore zone traffic and retain versions locally. All policy
            decisions are made by Lean.
          </p>
        </div>
        <button
          type="button"
          className="button"
          disabled={pending}
          onClick={() => change(emptyPolicy())}
        >
          New policy
        </button>
        <button
          type="button"
          className="button"
          disabled={!verified}
          onClick={() => downloadJson(policy.name, policy)}
        >
          Download policy
        </button>
      </header>
      <section className="workspace-panel space-y-3" aria-label="Load a policy">
        <div className="flex flex-wrap items-center gap-2">
          <label className="flex min-w-0 items-center gap-2 text-sm">
            <span className="sr-only">Load policy template</span>
            <select
              className="field max-w-72"
              value=""
              disabled={pending}
              onChange={(event) => {
                const t = templates.find((t) => t.key === event.target.value);
                if (t) {
                  change(fromValidated(t.text));
                  setVerified(false);
                }
              }}
            >
              <option value="" disabled>
                Load a policy template…
              </option>
              {templates.map((t) => (
                <option key={t.key} value={t.key}>
                  {t.label}
                </option>
              ))}
            </select>
          </label>
          <OpenFile
            maxBytes={MAX_DOCUMENT_BYTES}
            onOpen={(text) => void load(text)}
            onError={(message) => setError(new ApiError("file", message))}
          />
          <span className="ml-auto text-xs text-soft">
            {size.toLocaleString()} / {MAX_DOCUMENT_BYTES.toLocaleString()} bytes
          </span>
        </div>
        <details>
          <summary className="cursor-pointer text-sm font-semibold">
            Paste JSON or firewall export
          </summary>
          <label className="field-label mt-2">
            Policy or firewall export
            <textarea
              className="field min-h-32 font-mono"
              value={raw}
              onChange={(e) => setRaw(e.target.value)}
              placeholder="Paste a policy document or a supported firewall export"
            />
          </label>
          <button
            type="button"
            className="button mt-2"
            disabled={!raw.trim() || pending}
            onClick={() => void load(raw)}
          >
            Validate and load
          </button>
          <p className="mt-2 text-xs text-soft">
            Policies with explicit priorities are converted to their equivalent evaluation order.
            Imported rules retain their partial scope.
          </p>
        </details>
      </section>
      <nav aria-label="Studio tools" className="flex flex-wrap gap-2">
        {(
          [
            ["edit", "Policy editor"],
            ["topology", "Network topology"],
            ["history", "Version history"],
            ["suite", "Test suite"],
          ] as const
        ).map(([key, title]) => (
          <button
            type="button"
            key={key}
            className={`button ${tab === key ? "button-primary" : ""}`}
            aria-pressed={tab === key}
            onClick={() => {
              running.current?.abort();
              setPending(false);
              setTab(key);
            }}
          >
            {title}
          </button>
        ))}
      </nav>
      {error && <Failure error={error} />}
      {tab === "edit" && (
        <section className="workspace-panel space-y-5">
          <PolicyForm policy={policy} onChange={change} />
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              className="button"
              disabled={pending}
              onClick={() => void run(true)}
            >
              Validate policy
            </button>
            <button
              type="button"
              className="button button-primary"
              disabled={pending}
              onClick={() => void run(false)}
            >
              Analyze policy
            </button>
            {pending && (
              <button
                type="button"
                className="button"
                onClick={() => {
                  running.current?.abort();
                  setPending(false);
                }}
              >
                Cancel
              </button>
            )}
            {verified && (
              <p role="status" className="text-sm font-semibold text-allow">
                Policy validated by Lean.
              </p>
            )}
          </div>
          <details>
            <summary className="cursor-pointer font-semibold">Canonical JSON preview</summary>
            <pre className="mt-2 max-h-80 overflow-auto rounded bg-sunken p-3 text-xs whitespace-pre-wrap [overflow-wrap:anywhere]">
              {document}
            </pre>
          </details>
          {report && <ReportView report={report} />}
        </section>
      )}
      {tab === "topology" && <Topology key={document} policy={policy} />}
      {tab === "suite" && <SuitePanel key={document} policy={policy} />}
      {tab === "history" && (
        <VersionHistory document={document} name={policy.name} onLoad={(text) => void load(text)} />
      )}
    </div>
  );
}
