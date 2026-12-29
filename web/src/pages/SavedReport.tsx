import { useEffect, useState } from "react";
import { Link } from "wouter";
import { ApiError, deleteAnalysis, getAnalysis } from "../api/client";
import type { Analysis } from "../api/types";
import { ReportView } from "../components/ReportView";
import { downloadJson, downloadReportText } from "../lib/download";

type State =
  | { kind: "loading" }
  | { kind: "failed"; message: string }
  | { kind: "deleted" }
  | { kind: "ready"; analysis: Analysis & { id: string } };

function useFragment(): string {
  const [fragment, setFragment] = useState(location.hash.slice(1));
  useEffect(() => {
    const update = () => setFragment(location.hash.slice(1));
    addEventListener("hashchange", update);
    return () => removeEventListener("hashchange", update);
  }, []);
  return fragment;
}

function messageOf(error: unknown): string {
  return error instanceof ApiError
    ? error.message
    : "The answer could not be shown. Reload the page and try again.";
}

export function SavedReport() {
  const id = useFragment();
  return <ReportForId key={id} id={id} />;
}

function ReportForId({ id }: { id: string }) {
  const [state, setState] = useState<State>({ kind: "loading" });
  const [confirming, setConfirming] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  useEffect(() => {
    if (!/^[0-9a-f]{32}$/.test(id)) {
      setState({ kind: "failed", message: "This link is incomplete." });
      return;
    }
    const controller = new AbortController();
    setState({ kind: "loading" });
    getAnalysis(id, controller.signal).then(
      (analysis) => {
        if (!controller.signal.aborted) setState({ kind: "ready", analysis: { ...analysis, id } });
      },
      (error: unknown) => {
        if (!controller.signal.aborted) setState({ kind: "failed", message: messageOf(error) });
      },
    );
    return () => controller.abort();
  }, [id]);

  async function remove(target: string) {
    setDeleteError(null);
    setDeleting(true);
    try {
      await deleteAnalysis(target);
      setState({ kind: "deleted" });
    } catch (error) {
      setDeleteError(messageOf(error));
    } finally {
      setDeleting(false);
    }
  }

  if (state.kind !== "ready") {
    const text = {
      loading: "Loading the report…",
      deleted: "The report was deleted.",
      failed: state.kind === "failed" ? state.message : "",
    }[state.kind];
    return (
      <div className="mx-auto w-full max-w-3xl px-4 py-10 sm:px-6">
        <h1 className="text-xl font-bold">Saved report</h1>
        <p role="status" className="mt-2">
          {text}
        </p>
        {state.kind !== "loading" && (
          <p className="mt-4">
            <Link href="/analyze" className="link">
              Analyze a policy
            </Link>
          </p>
        )}
      </div>
    );
  }

  const { analysis } = state;
  return (
    <div className="mx-auto w-full max-w-3xl px-4 py-8 sm:px-6">
      <div className="mb-7 flex flex-wrap items-start gap-3">
        <div className="mr-auto min-w-0">
          <h1 className="text-xl font-bold [overflow-wrap:anywhere]">
            {analysis.report.policyName || "Unnamed policy"}
          </h1>
          <p className="mt-1 text-sm text-soft">
            Analyzed {new Date(analysis.createdAt ?? "").toLocaleString()} with version{" "}
            {analysis.report.engineVersion}. Deleted automatically{" "}
            {new Date(analysis.expiresAt ?? "").toLocaleString()}.
          </p>
        </div>
        <button
          type="button"
          className="button"
          onClick={() => downloadJson(analysis.report.policyName, analysis.report)}
        >
          Download report
        </button>
        <button
          type="button"
          className="button"
          onClick={() => downloadReportText(analysis.report)}
        >
          Download text
        </button>
        {confirming ? (
          <>
            <button
              type="button"
              className="button border-deny text-deny"
              disabled={deleting}
              onClick={() => remove(analysis.id)}
            >
              {deleting ? "Deleting…" : "Delete now"}
            </button>
            <button
              type="button"
              className="button"
              disabled={deleting}
              onClick={() => setConfirming(false)}
            >
              Keep it
            </button>
          </>
        ) : (
          <button type="button" className="button" onClick={() => setConfirming(true)}>
            Delete report
          </button>
        )}
      </div>
      {deleteError && (
        <p role="alert" className="mb-4 bg-deny-tint px-3 py-2 text-sm text-deny">
          {deleteError}
        </p>
      )}
      <ReportView report={analysis.report} />
    </div>
  );
}
