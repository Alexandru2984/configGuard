import type { ApiError } from "../api/client";
import type { Issue } from "../api/types";
import { plural } from "../lib/labels";

const kinds = { syntax: "Syntax", schema: "Structure", semantic: "Meaning" };

/** Why a request failed, with links to the places in the document. */
export function Failure({ error, onIssue }: { error: ApiError; onIssue?: (issue: Issue) => void }) {
  return (
    <div role="alert">
      <p className="text-lg font-bold text-deny">{error.message}</p>
      {error.issues.length > 0 && (
        <>
          <p className="mt-1 text-sm text-soft">
            {plural(error.issues.length, "problem")} to fix.{" "}
            {onIssue && "Select one to see it in the editor."}
          </p>
          <ul className="mt-3 divide-y divide-line border-t border-line">
            {error.issues.map((issue) => (
              <li key={`${issue.path}/${issue.code}/${issue.message}`}>
                {onIssue ? (
                  <button
                    type="button"
                    onClick={() => onIssue(issue)}
                    className="w-full py-2.5 text-left text-sm hover:bg-sunken"
                  >
                    <IssueDetails issue={issue} />
                  </button>
                ) : (
                  <div className="py-2.5 text-sm">
                    <IssueDetails issue={issue} />
                  </div>
                )}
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

function IssueDetails({ issue }: { issue: Issue }) {
  return (
    <>
      <span className="mr-2 text-soft">{kinds[issue.kind]}</span>
      <span className="[overflow-wrap:anywhere]">{issue.message}</span>
      <code className="mt-0.5 block text-soft">
        {issue.line === null
          ? issue.path || "whole document"
          : `line ${issue.line}${issue.column === null ? "" : `, column ${issue.column}`}`}
      </code>
    </>
  );
}
