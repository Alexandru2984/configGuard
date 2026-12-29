import { type Ref, useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "wouter";
import { ApiError, asApiError, compare, importRules, validate } from "../api/client";
import type { Comparison, ImportedPolicy, Issue } from "../api/types";
import { ComparisonView, type Side } from "../components/ComparisonView";
import Editor, { type EditorHandle } from "../components/Editor";
import { Failure } from "../components/Failure";
import { ImportChoice, type Selection } from "../components/ImportChoice";
import { Message } from "../components/Message";
import { OpenFile } from "../components/OpenFile";
import { DEFAULT_MAX_BYTES, unusable } from "../lib/document";
import { downloadJson } from "../lib/download";
import { chainIn, ruleFormat } from "../lib/rules";
import { versionPair, versionPairs } from "../lib/samples";
import { useVersion } from "../lib/useVersion";

/** One version as the server understood it. */
interface Source {
  policy: string;
  imported: ImportedPolicy | null;
}

type Sources = Record<Side, Source>;

type State =
  | { kind: "idle" }
  | { kind: "running" }
  | { kind: "cancelled" }
  /** `side` is the version that caused the failure, if one did. */
  | { kind: "failed"; error: ApiError; side: Side | null }
  | { kind: "done"; comparison: Comparison; sources: Sources };

const titles: Record<Side, string> = { before: "Current version", after: "New version" };

async function read(text: string, selection: Selection, signal: AbortSignal): Promise<Source> {
  const format = ruleFormat(text);
  if (format) {
    const chain = selection.chain && chainIn(format, selection.chain);
    const body = JSON.stringify({ text, ...selection, chain });
    const imported = await importRules(format, body, signal);
    return { policy: JSON.stringify(imported.policy), imported };
  }
  // Checked alone, so that positions in errors refer to this document.
  const { valid, issues } = await validate(text, signal);
  if (!valid) throw new ApiError("invalid_policy", "This is not a valid policy.", issues);
  return { policy: text, imported: null };
}

/** The question that both versions answer. Its choices are the ones of either version. */
function questionOf({ before, after }: Sources) {
  const all = [after.imported, before.imported].filter((i) => i !== null);
  const [first] = all;
  if (!first) return null;
  return {
    ...first,
    families: first.families.filter((f) => all.every((i) => i.families.includes(f))),
    chains: [...new Set(all.flatMap((i) => i.chains.map((c) => chainIn(first.format, c))))],
    interfaces: [...new Set(all.flatMap((i) => i.interfaces))],
    availableGroups: [
      ...new Map(all.flatMap((i) => i.availableGroups.map((g) => [g.id, g]))).values(),
    ],
  };
}

export default function Compare() {
  const [params] = useSearchParams();
  const initial = useRef(versionPair(params.get("sample")));
  const before = useRef<EditorHandle>(null);
  const after = useRef<EditorHandle>(null);
  const editors = { before, after };
  const running = useRef<AbortController | null>(null);
  const maxBytes = useVersion()?.limits.documentBytes ?? DEFAULT_MAX_BYTES;

  const [state, setState] = useState<State>({ kind: "idle" });
  const [stale, setStale] = useState(false);
  /** Stays visible while another chain or interface is compared. */
  const [question, setQuestion] = useState<ReturnType<typeof questionOf>>(null);

  useEffect(() => () => running.current?.abort(), []);

  async function run(selection: Selection = {}) {
    running.current?.abort();
    const controller = new AbortController();
    const { signal } = controller;
    running.current = controller;
    setState({ kind: "running" });
    setStale(false);
    const texts = {
      before: before.current?.getText() ?? "",
      after: after.current?.getText() ?? "",
    };

    async function load(side: Side, selection: Selection): Promise<Source | null> {
      const text = texts[side];
      try {
        const problem = unusable(text, text, maxBytes);
        if (problem) throw problem;
        return await read(text, selection, signal);
      } catch (error) {
        if (!signal.aborted) {
          setQuestion(null);
          setState({ kind: "failed", error: asApiError(error), side });
        }
        return null;
      }
    }

    const next = await load("after", selection);
    if (!next || signal.aborted) return;
    // Both versions have to answer the same question, so the choice made for one holds for the other.
    const { family, chain, inInterface, outInterface, groups } = next.imported ?? selection;
    const current = await load("before", { family, chain, inInterface, outInterface, groups });
    if (!current || signal.aborted) return;
    const sources = { before: current, after: next };
    setQuestion(questionOf(sources));
    try {
      const comparison = await compare(current.policy, next.policy, signal);
      if (!signal.aborted) setState({ kind: "done", comparison, sources });
    } catch (error) {
      if (!signal.aborted) setState({ kind: "failed", error: asApiError(error), side: null });
    }
  }

  function reset() {
    running.current?.abort();
    setQuestion(null);
    setState({ kind: "idle" });
  }

  function load(key: string) {
    const pair = versionPair(key);
    before.current?.setText(pair.before);
    after.current?.setText(pair.after);
    reset();
  }

  function swap() {
    const current = before.current?.getText() ?? "";
    before.current?.setText(after.current?.getText() ?? "");
    after.current?.setText(current);
    reset();
  }

  function reveal(side: Side | null, issue: Issue) {
    const editor = editors[side ?? "after"].current;
    if (issue.line !== null) editor?.revealPosition(issue.line, issue.column);
    else editor?.revealPointer(issue.path);
  }

  function revealRule(side: Side, id: string, sources: Sources) {
    const { imported } = sources[side];
    const line = imported?.lines[imported.policy.rules.findIndex((r) => r.id === id)];
    if (line === undefined) editors[side].current?.revealRule(id);
    else editors[side].current?.revealPosition(line, null);
  }

  return (
    <div className="mx-auto w-full max-w-[90rem] flex-1 px-4 py-5 sm:px-6">
      <div className="flex flex-wrap items-center gap-2 pb-4">
        <h1 className="mr-auto text-lg font-bold">Compare two versions</h1>
        <button type="button" className="button" onClick={swap}>
          Swap versions
        </button>
        <label className="flex items-center gap-2 text-sm">
          <span className="sr-only">Load an example</span>
          <select
            className="button max-w-60 font-medium"
            value=""
            onChange={(e) => load(e.target.value)}
          >
            <option value="" disabled>
              Load an example…
            </option>
            {versionPairs.map((p) => (
              <option key={p.key} value={p.key}>
                {p.label}
              </option>
            ))}
          </select>
        </label>
      </div>
      <div className="grid gap-x-5 gap-y-4 lg:grid-cols-2">
        {(["before", "after"] as const).map((side) => (
          <Version
            key={side}
            title={titles[side]}
            editor={editors[side]}
            initialText={initial.current[side]}
            maxBytes={maxBytes}
            onChange={() => setStale(true)}
            onOpen={(text) => {
              editors[side].current?.setText(text);
              reset();
            }}
          />
        ))}
      </div>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 py-4">
        {state.kind === "running" ? (
          <button
            type="button"
            className="button"
            onClick={() => {
              running.current?.abort();
              setState({ kind: "cancelled" });
            }}
          >
            Cancel
          </button>
        ) : (
          <button type="button" className="button button-primary" onClick={() => run()}>
            Compare versions
          </button>
        )}
        <p className="text-sm text-soft">Both versions are compared and not stored.</p>
      </div>

      <section aria-labelledby="result-heading" className="workspace-panel mt-4">
        <div className="flex min-h-[3.1rem] flex-wrap items-center gap-2 pb-3">
          <h2 id="result-heading" className="mr-auto text-lg font-bold">
            Result
          </h2>
          {state.kind === "done" && (
            <button
              type="button"
              className="button"
              onClick={() =>
                downloadJson(`${state.comparison.after.name} comparison`, state.comparison)
              }
            >
              Download comparison
            </button>
          )}
        </div>
        {question && !stale && <ImportChoice imported={question} onChange={run} />}
        <div aria-live="polite">
          {state.kind === "idle" && (
            <Message>
              Put the rules you have now on one side and the ones you want to apply on the other, as
              the output of <code>iptables-save</code>, <code>nft list ruleset</code> or{" "}
              <code>aws ec2 describe-security-groups</code>, or as{" "}
              <Link href="/docs" className="link">
                policies
              </Link>
              . The result is the traffic that they treat differently.
            </Message>
          )}
          {state.kind === "running" && (
            <Message>Comparing… Large policies can take several seconds.</Message>
          )}
          {state.kind === "cancelled" && (
            <Message>
              Cancelled in this browser. The server may finish processing the request.
            </Message>
          )}
          {state.kind === "failed" && (
            <>
              {state.side && <p className="mb-1 text-sm font-semibold">{titles[state.side]}</p>}
              <Failure error={state.error} onIssue={(issue) => reveal(state.side, issue)} />
            </>
          )}
          {state.kind === "done" && stale && (
            <p className="mb-4 bg-warn-tint px-3 py-2 text-sm text-warn">
              A version has changed since this comparison.
            </p>
          )}
        </div>
        {state.kind === "done" && (
          <ComparisonView
            comparison={state.comparison}
            onRule={stale ? undefined : (side, id) => revealRule(side, id, state.sources)}
          />
        )}
      </section>
    </div>
  );
}

interface VersionProps {
  title: string;
  editor: Ref<EditorHandle>;
  initialText: string;
  maxBytes: number;
  onChange: () => void;
  onOpen: (text: string) => void;
}

function Version({ title, editor, initialText, maxBytes, onChange, onOpen }: VersionProps) {
  const [fileError, setFileError] = useState<string | null>(null);
  return (
    <section
      aria-label={title}
      className="workspace-panel flex h-[44dvh] min-h-72 min-w-0 flex-col"
    >
      <div className="flex items-center gap-2 pb-2">
        <h2 className="mr-auto font-semibold">{title}</h2>
        <OpenFile
          label={`${title} file`}
          maxBytes={maxBytes}
          onOpen={(text) => {
            setFileError(null);
            onOpen(text);
          }}
          onError={setFileError}
        />
      </div>
      {fileError && (
        <p role="alert" className="mb-2 bg-deny-tint px-3 py-2 text-sm text-deny">
          {fileError}
        </p>
      )}
      <div className="min-h-0 flex-1 overflow-hidden">
        <Editor ref={editor} label={title} initialText={initialText} onChange={onChange} />
      </div>
    </section>
  );
}
