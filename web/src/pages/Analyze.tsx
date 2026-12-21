import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "wouter";
import { ApiError, analyze, importIptables } from "../api/client";
import type { Analysis, ImportedPolicy, Issue, Report } from "../api/types";
import Editor, { type EditorHandle } from "../components/Editor";
import { ImportChoice, type Selection } from "../components/ImportChoice";
import { ReportView } from "../components/ReportView";
import { downloadReport } from "../lib/download";
import { isIptables, lineNotes } from "../lib/iptables";
import { plural } from "../lib/labels";
import { samples, sampleText } from "../lib/samples";
import { useVersion } from "../lib/useVersion";

type State =
  | { kind: "idle" }
  | { kind: "running" }
  | { kind: "cancelled" }
  | { kind: "failed"; error: ApiError }
  | { kind: "done"; analysis: Analysis };

/** Used until the server has told its own limit. */
const DEFAULT_MAX_BYTES = 262_144;

function byteLength(text: string): number {
  return new TextEncoder().encode(text).length;
}

export default function Analyze() {
  const [params] = useSearchParams();
  const initialText = useRef(sampleText(params.get("sample")));
  const editor = useRef<EditorHandle>(null);
  const file = useRef<HTMLInputElement>(null);
  const running = useRef<AbortController | null>(null);
  const version = useVersion();
  const maxBytes = version?.limits.documentBytes ?? DEFAULT_MAX_BYTES;

  const [state, setState] = useState<State>({ kind: "idle" });
  const [stale, setStale] = useState(false);
  const [store, setStore] = useState(false);
  const [fileError, setFileError] = useState<string | null>(null);
  /** The last import, which stays visible while another chain or interface is analyzed. */
  const [imported, setImported] = useState<ImportedPolicy | null>(null);

  useEffect(() => () => running.current?.abort(), []);

  const mark = useCallback((text: string, report: Report, source: ImportedPolicy | null) => {
    // Notes about a text that is no longer there would be wrong.
    if (editor.current?.getText() !== text) return;
    if (source) editor.current.markLines(lineNotes(source, report));
    else {
      const unused = report.rules.filter((r) => r.status === "unreachable");
      editor.current.markUnused(unused.map((r) => r.id));
    }
  }, []);

  async function run(selection: Selection = {}) {
    const text = editor.current?.getText() ?? "";
    const rules = isIptables(text);
    const body = rules ? JSON.stringify({ text, ...selection }) : text;
    setFileError(null);
    if (!rules) setImported(null);
    running.current?.abort();
    if (text.trim() === "") {
      const message = "There is nothing to analyze. Paste rules or a policy into the editor.";
      setState({ kind: "failed", error: new ApiError("empty", message) });
      return;
    }
    if (byteLength(body) > maxBytes) {
      const message = `The document is larger than ${maxBytes / 1024} KiB, the most the server accepts.`;
      setState({ kind: "failed", error: new ApiError("document_too_large", message) });
      return;
    }
    const controller = new AbortController();
    running.current = controller;
    setState({ kind: "running" });
    setStale(false);
    try {
      const source = rules ? await importIptables(body, controller.signal) : null;
      if (controller.signal.aborted) return;
      setImported(source);
      const document = source ? JSON.stringify(source.policy) : text;
      const analysis = await analyze(document, store, controller.signal);
      if (controller.signal.aborted) return;
      setState({ kind: "done", analysis });
      mark(text, analysis.report, source);
    } catch (error) {
      if (controller.signal.aborted) return;
      const known =
        error instanceof ApiError
          ? error
          : new ApiError(
              "unknown",
              "The answer could not be shown. Reload the page and try again.",
            );
      setState({ kind: "failed", error: known });
    }
  }

  function cancel() {
    running.current?.abort();
    setState({ kind: "cancelled" });
  }

  function replace(text: string) {
    editor.current?.setText(text);
    running.current?.abort();
    setImported(null);
    setState({ kind: "idle" });
  }

  async function open(selected: File | undefined) {
    if (!selected) return;
    setFileError(null);
    if (selected.size > maxBytes) {
      setFileError(`${selected.name} is larger than ${maxBytes / 1024} KiB.`);
      return;
    }
    try {
      const bytes = await selected.arrayBuffer();
      replace(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    } catch {
      setFileError(`${selected.name} is not a UTF-8 text file.`);
    }
  }

  function reveal(issue: Issue) {
    if (issue.line !== null) editor.current?.revealPosition(issue.line, issue.column);
    else editor.current?.revealPointer(issue.path);
  }

  function revealRule(id: string, report: Report) {
    const line = imported?.lines[report.rules.findIndex((r) => r.id === id)];
    if (line === undefined) editor.current?.revealRule(id);
    else editor.current?.revealPosition(line, null);
  }

  return (
    <div className="mx-auto grid w-full max-w-[90rem] flex-1 gap-x-10 gap-y-8 px-4 py-5 sm:px-6 lg:grid-cols-2">
      <section
        aria-labelledby="policy-heading"
        className="flex h-[70dvh] min-h-96 min-w-0 flex-col lg:sticky lg:top-5 lg:h-[calc(100dvh-6.5rem)]"
      >
        <div className="flex flex-wrap items-center gap-2 pb-3">
          <h1 id="policy-heading" className="mr-auto text-lg font-bold">
            Policy
          </h1>
          <label className="flex items-center gap-2 text-sm">
            <span className="sr-only">Load an example</span>
            <select
              className="button max-w-52 font-medium"
              value=""
              onChange={(e) => replace(sampleText(e.target.value))}
            >
              <option value="" disabled>
                Load an example…
              </option>
              {samples.map((s) => (
                <option key={s.key} value={s.key}>
                  {s.label}
                </option>
              ))}
            </select>
          </label>
          <input
            ref={file}
            type="file"
            accept=".json,.rules,.txt,.v4,application/json,text/plain"
            className="hidden"
            aria-label="Policy file"
            onChange={(e) => {
              void open(e.target.files?.[0]);
              e.target.value = "";
            }}
          />
          <button type="button" className="button" onClick={() => file.current?.click()}>
            Open file
          </button>
        </div>
        {fileError && (
          <p role="alert" className="mb-3 bg-deny-tint px-3 py-2 text-sm text-deny">
            {fileError}
          </p>
        )}
        <div className="min-h-0 flex-1 overflow-hidden">
          <Editor ref={editor} initialText={initialText.current} onChange={() => setStale(true)} />
        </div>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2 pt-3">
          {state.kind === "running" ? (
            <button type="button" className="button" onClick={cancel}>
              Cancel
            </button>
          ) : (
            <button type="button" className="button button-primary" onClick={() => run()}>
              Analyze policy
            </button>
          )}
          {version?.storage.enabled ? (
            <label className="flex cursor-pointer items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={store}
                onChange={(e) => setStore(e.target.checked)}
                className="accent-ink"
              />
              Save the report for {version.storage.retentionHours} hours and create a link
            </label>
          ) : (
            <p className="text-sm text-soft">The policy is analyzed and not stored.</p>
          )}
        </div>
      </section>

      <section aria-labelledby="result-heading" className="min-w-0">
        <div className="flex min-h-[3.1rem] flex-wrap items-center gap-2 pb-3">
          <h2 id="result-heading" className="mr-auto text-lg font-bold">
            Result
          </h2>
          {state.kind === "done" && imported && (
            <button
              type="button"
              className="button"
              title="Replaces the rules in the editor, so that you can add invariants"
              onClick={() => replace(`${JSON.stringify(imported.policy, null, 2)}\n`)}
            >
              Edit as policy
            </button>
          )}
          {state.kind === "done" && (
            <button
              type="button"
              className="button"
              onClick={() => downloadReport(state.analysis.report)}
            >
              Download report
            </button>
          )}
        </div>
        {imported && <ImportChoice imported={imported} onChange={run} />}
        <div aria-live="polite">
          {state.kind === "idle" && (
            <Message>
              Paste the output of <code>iptables-save</code>, or write a policy, then analyze it.
              The{" "}
              <Link href="/docs" className="link">
                documentation
              </Link>{" "}
              describes both.
            </Message>
          )}
          {state.kind === "running" && (
            <Message>Analyzing… Large policies can take several seconds.</Message>
          )}
          {state.kind === "cancelled" && (
            <Message>Cancelled. The server discards the result.</Message>
          )}
          {state.kind === "failed" && <Failure error={state.error} onIssue={reveal} />}
          {state.kind === "done" && stale && (
            <p className="mb-4 bg-warn-tint px-3 py-2 text-sm text-warn">
              The policy has changed since this analysis.
            </p>
          )}
          {state.kind === "done" && <SavedLink analysis={state.analysis} />}
        </div>
        {state.kind === "done" && (
          <ReportView
            report={state.analysis.report}
            onRule={(id) => revealRule(id, state.analysis.report)}
          />
        )}
      </section>
    </div>
  );
}

function Message({ children }: { children: React.ReactNode }) {
  return <p className="max-w-prose leading-relaxed text-soft">{children}</p>;
}

function SavedLink({ analysis }: { analysis: Analysis }) {
  const [copied, setCopied] = useState(false);
  if (!analysis.id) return null;
  // The identifier is in the fragment, which browsers never send to a server.
  const path = `/report#${analysis.id}`;
  return (
    <div className="mb-5 bg-sunken p-3 text-sm">
      <p>
        Saved until {new Date(analysis.expiresAt ?? "").toLocaleString()}. Anyone with the link can
        read and delete the report.
      </p>
      <p className="mt-2 flex flex-wrap items-center gap-3">
        <a href={path} className="font-semibold underline underline-offset-3">
          Open saved report
        </a>
        <button
          type="button"
          className="font-semibold underline underline-offset-3"
          onClick={async () => {
            try {
              await navigator.clipboard.writeText(new URL(path, location.href).href);
              setCopied(true);
            } catch {
              setCopied(false);
            }
          }}
        >
          {copied ? "Link copied" : "Copy link"}
        </button>
      </p>
    </div>
  );
}

const kinds = { syntax: "Syntax", schema: "Structure", semantic: "Meaning" };

function Failure({ error, onIssue }: { error: ApiError; onIssue: (issue: Issue) => void }) {
  return (
    <div role="alert">
      <p className="text-lg font-bold text-deny">{error.message}</p>
      {error.issues.length > 0 && (
        <>
          <p className="mt-1 text-sm text-soft">
            {plural(error.issues.length, "problem")} to fix. Select one to see it in the editor.
          </p>
          <ul className="mt-3 divide-y divide-line border-t border-line">
            {error.issues.map((issue) => (
              <li key={`${issue.path}/${issue.code}/${issue.message}`}>
                <button
                  type="button"
                  onClick={() => onIssue(issue)}
                  className="w-full py-2.5 text-left text-sm hover:bg-sunken"
                >
                  <span className="mr-2 text-soft">{kinds[issue.kind]}</span>
                  <span className="[overflow-wrap:anywhere]">{issue.message}</span>
                  <code className="mt-0.5 block text-soft">
                    {issue.line === null
                      ? issue.path || "whole document"
                      : `line ${issue.line}${issue.column === null ? "" : `, column ${issue.column}`}`}
                  </code>
                </button>
              </li>
            ))}
          </ul>
        </>
      )}
      {error.requestId && (
        <p className="mt-3 text-xs text-soft">
          Request <code>{error.requestId}</code>
        </p>
      )}
    </div>
  );
}
