import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "wouter";
import { ApiError, analyze } from "../api/client";
import type { Analysis, Issue } from "../api/types";
import Editor, { type EditorHandle } from "../components/Editor";
import { ReportView } from "../components/ReportView";
import { downloadReport } from "../lib/download";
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

  useEffect(() => () => running.current?.abort(), []);

  const run = useCallback(async () => {
    const text = editor.current?.getText() ?? "";
    setFileError(null);
    if (byteLength(text) > maxBytes) {
      const message = `The document is larger than ${maxBytes / 1024} KiB, the most the server accepts.`;
      setState({ kind: "failed", error: new ApiError("document_too_large", message) });
      return;
    }
    running.current?.abort();
    const controller = new AbortController();
    running.current = controller;
    setState({ kind: "running" });
    setStale(false);
    try {
      const analysis = await analyze(text, store, controller.signal);
      if (!controller.signal.aborted) setState({ kind: "done", analysis });
    } catch (error) {
      if (controller.signal.aborted) return;
      const known =
        error instanceof ApiError ? error : new ApiError("unknown", "Something went wrong.");
      setState({ kind: "failed", error: known });
    }
  }, [maxBytes, store]);

  function cancel() {
    running.current?.abort();
    setState({ kind: "cancelled" });
  }

  function replace(text: string) {
    editor.current?.setText(text);
    running.current?.abort();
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
    if (issue.line !== null) editor.current?.revealPosition(issue.line, issue.column ?? 1);
    else editor.current?.revealPointer(issue.path);
  }

  return (
    <div className="mx-auto grid w-full max-w-[90rem] flex-1 gap-5 px-4 py-5 sm:px-6 lg:grid-cols-2">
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
            accept=".json,application/json"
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
          <p role="alert" className="mb-3 rounded-md bg-deny-tint px-3 py-2 text-sm text-deny">
            {fileError}
          </p>
        )}
        <div className="min-h-0 flex-1 overflow-hidden rounded-lg border border-line">
          <Editor ref={editor} initialText={initialText.current} onChange={() => setStale(true)} />
        </div>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2 pt-3">
          {state.kind === "running" ? (
            <button type="button" className="button" onClick={cancel}>
              Cancel
            </button>
          ) : (
            <button type="button" className="button button-primary" onClick={run}>
              Analyze policy
            </button>
          )}
          {version?.storage.enabled ? (
            <label className="flex cursor-pointer items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={store}
                onChange={(e) => setStore(e.target.checked)}
                className="accent-accent"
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
        <div aria-live="polite">
          {state.kind === "idle" && (
            <Message>
              Edit the policy or load your own, then analyze it. The{" "}
              <Link href="/docs" className="link">
                documentation
              </Link>{" "}
              describes the format.
            </Message>
          )}
          {state.kind === "running" && (
            <Message>
              <span className="mr-2 inline-block size-3 animate-pulse rounded-full bg-accent align-middle motion-reduce:animate-none" />
              Analyzing… Large policies can take several seconds.
            </Message>
          )}
          {state.kind === "cancelled" && (
            <Message>Cancelled. The server discards the result.</Message>
          )}
          {state.kind === "failed" && <Failure error={state.error} onIssue={reveal} />}
          {state.kind === "done" && stale && (
            <p className="mb-3 rounded-md bg-note-tint px-3 py-2 text-sm text-note">
              The policy has changed since this analysis.
            </p>
          )}
          {state.kind === "done" && <SavedLink analysis={state.analysis} />}
        </div>
        {state.kind === "done" && (
          <ReportView
            report={state.analysis.report}
            onRule={(id) => editor.current?.revealRule(id)}
          />
        )}
      </section>
    </div>
  );
}

function Message({ children }: { children: React.ReactNode }) {
  return (
    <p className="rounded-lg border border-dashed border-line p-6 text-sm leading-relaxed text-soft">
      {children}
    </p>
  );
}

function SavedLink({ analysis }: { analysis: Analysis }) {
  const [copied, setCopied] = useState(false);
  if (!analysis.id) return null;
  // The identifier is in the fragment, which browsers never send to a server.
  const path = `/report#${analysis.id}`;
  return (
    <div className="mb-4 rounded-md bg-note-tint p-3 text-sm text-note">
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
    <div role="alert" className="rounded-lg border border-deny bg-panel p-4">
      <p className="font-semibold text-deny">{error.message}</p>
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
                      : `line ${issue.line}, column ${issue.column}`}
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
