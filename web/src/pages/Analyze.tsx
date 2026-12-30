import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "wouter";
import { type ApiError, analyze, asApiError, importRules } from "../api/client";
import type { Analysis, Family, ImportedPolicy, Issue, Report } from "../api/types";
import Editor, { type EditorHandle } from "../components/Editor";
import { Failure } from "../components/Failure";
import { ImportChoice, type Selection } from "../components/ImportChoice";
import { Message } from "../components/Message";
import { OpenFile } from "../components/OpenFile";
import { PolicyTools } from "../components/PolicyTools";
import { ReportView } from "../components/ReportView";
import { DEFAULT_MAX_BYTES, unusable } from "../lib/document";
import { downloadJson, downloadReportText } from "../lib/download";
import { familyLabel } from "../lib/labels";
import { sendToStudio } from "../lib/policy";
import { lineNotes, ruleFormat } from "../lib/rules";
import { samples, sampleText } from "../lib/samples";
import { useVersion } from "../lib/useVersion";

type State =
  | { kind: "idle" }
  | { kind: "running" }
  | { kind: "cancelled" }
  | { kind: "failed"; error: ApiError }
  | { kind: "done"; analysis: Analysis; document: string };

export default function Analyze() {
  const [params] = useSearchParams();
  const initialText = useRef(sampleText(params.get("sample")));
  const editor = useRef<EditorHandle>(null);
  const running = useRef<AbortController | null>(null);
  const version = useVersion();
  const maxBytes = version?.limits.documentBytes ?? DEFAULT_MAX_BYTES;

  const [documentText, setDocumentText] = useState(initialText.current);
  const documentBytes = new TextEncoder().encode(documentText).length;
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
    const format = ruleFormat(text);
    const body = format ? JSON.stringify({ text, ...selection }) : text;
    setFileError(null);
    if (!format) setImported(null);
    running.current?.abort();
    const problem = unusable(text, body, maxBytes);
    if (problem) {
      setState({ kind: "failed", error: problem });
      return;
    }
    const controller = new AbortController();
    running.current = controller;
    setState({ kind: "running" });
    setStale(false);
    try {
      const source = format ? await importRules(format, body, controller.signal) : null;
      if (controller.signal.aborted) return;
      setImported(source);
      const document = source ? JSON.stringify(source.policy) : text;
      const analysis = await analyze(document, store, controller.signal);
      if (controller.signal.aborted) return;
      setState({ kind: "done", analysis, document });
      mark(text, analysis.report, source);
    } catch (error) {
      if (controller.signal.aborted) return;
      setState({ kind: "failed", error: asApiError(error) });
    }
  }

  function cancel() {
    running.current?.abort();
    setState({ kind: "cancelled" });
  }

  function replace(text: string) {
    setFileError(null);
    editor.current?.setText(text);
    setDocumentText(text);
    running.current?.abort();
    setImported(null);
    setStale(false);
    setState({ kind: "idle" });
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
    <div className="mx-auto grid w-full max-w-[90rem] flex-1 gap-x-5 gap-y-6 px-3 py-5 sm:px-6 lg:grid-cols-[minmax(0,0.95fr)_minmax(0,1.05fr)]">
      <section
        aria-labelledby="policy-heading"
        className="workspace-panel flex h-[68dvh] min-h-96 min-w-0 flex-col lg:sticky lg:top-5 lg:h-[calc(100dvh-6.5rem)]"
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
          <OpenFile maxBytes={maxBytes} onOpen={replace} onError={setFileError} />
        </div>
        {fileError && (
          <p role="alert" className="mb-3 bg-deny-tint px-3 py-2 text-sm text-deny">
            {fileError}
          </p>
        )}
        <div className="min-h-0 flex-1 overflow-hidden rounded-lg border border-line">
          <Editor
            ref={editor}
            label="Policy document"
            initialText={initialText.current}
            onChange={(text) => {
              setStale(true);
              setDocumentText(text);
            }}
          />
        </div>
        <div className="flex flex-wrap items-center justify-between gap-1 pt-2 text-xs text-soft">
          <span>{ruleFormat(documentText) ?? "JSON policy"}</span>
          <span className={documentBytes > maxBytes ? "text-deny" : ""}>
            {documentBytes.toLocaleString()} / {maxBytes.toLocaleString()} bytes
          </span>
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

      <section aria-labelledby="result-heading" className="workspace-panel min-w-0 space-y-4">
        <div className="flex min-h-[3.1rem] flex-wrap items-center gap-2 pb-3">
          <h2 id="result-heading" className="mr-auto text-lg font-bold">
            Result
          </h2>
          {state.kind === "done" && imported && !stale && (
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
            <>
              <button
                type="button"
                className="button"
                onClick={() =>
                  downloadJson(state.analysis.report.policyName, state.analysis.report)
                }
              >
                Download report
              </button>
              <button
                type="button"
                className="button"
                onClick={() => downloadReportText(state.analysis.report)}
              >
                Download text
              </button>
            </>
          )}
        </div>
        {imported && !stale && <ImportChoice imported={imported} onChange={run} />}
        {!stale &&
          imported?.families.length === 1 &&
          (imported.format === "iptables" || imported.format === "nftables") && (
            <OtherFamily imported={imported} />
          )}
        <div aria-live="polite">
          {state.kind === "idle" && (
            <Message>
              Paste the output of <code>iptables-save</code> and <code>ip6tables-save</code>, of{" "}
              <code>nft list ruleset</code> or of <code>aws ec2 describe-security-groups</code>, or
              write a policy, then analyze it. The{" "}
              <Link href="/docs" className="link">
                documentation
              </Link>{" "}
              describes all of them, including UFW, firewalld and Azure NSG exports.
            </Message>
          )}
          {state.kind === "running" && (
            <Message>Analyzing… Large policies can take several seconds.</Message>
          )}
          {state.kind === "cancelled" && (
            <Message>
              Cancelled in this browser. The server may finish processing and save a requested
              report.
            </Message>
          )}
          {state.kind === "failed" && <Failure error={state.error} onIssue={reveal} />}
          {state.kind === "done" && stale && (
            <p className="mb-4 bg-warn-tint px-3 py-2 text-sm text-warn">
              The policy has changed since this analysis.
            </p>
          )}
          {state.kind === "done" && <SavedLink analysis={state.analysis} />}
        </div>
        {state.kind === "done" && !stale && (
          <Link href="/studio" className="button" onClick={() => sendToStudio(state.document)}>
            Open in policy studio
          </Link>
        )}
        {state.kind === "done" && !stale && (
          <PolicyTools document={state.document} report={state.analysis.report} onApply={replace} />
        )}
        {state.kind === "done" && (
          <ReportView
            report={state.analysis.report}
            onRule={stale ? undefined : (id) => revealRule(id, state.analysis.report)}
          />
        )}
      </section>
    </div>
  );
}

/** Linux filters the families separately, which is easy to forget. */
function OtherFamily({ imported }: { imported: ImportedPolicy }) {
  const [other, command]: [Family, string] =
    imported.family === "ipv4" ? ["ipv6", "ip6tables-save"] : ["ipv4", "iptables-save"];
  const name = familyLabel[other];
  return (
    <p className="-mt-2 mb-6 max-w-prose text-sm leading-relaxed text-soft">
      {imported.format === "nftables" ? (
        <>
          No input, forward or output chain in this text filters {name}. If the text is complete,
          nftables lets all {name} connections through.
        </>
      ) : (
        <>
          {name} has rules of its own, which are not in this text. To check them too, add the output
          of <code>{command}</code>.
        </>
      )}
    </p>
  );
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
