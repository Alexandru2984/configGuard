import { type ReactNode, useState } from "react";
import type { Finding, InvariantResult, Packet, QueryResult, Report } from "../api/types";
import {
  classes,
  classLabel,
  describePacket,
  familyLabel,
  plural,
  severities,
  severityLabel,
} from "../lib/labels";
import { FindingItem, type FindingProps } from "./FindingItem";
import { PacketTrace } from "./PacketTrace";
import { RuleList } from "./RuleList";

type Grouping = "rule" | "class" | "severity";

const groupings: { key: Grouping; label: string }[] = [
  { key: "rule", label: "Rule" },
  { key: "class", label: "Category" },
  { key: "severity", label: "Severity" },
];

export function ReportView({ report, onRule }: FindingProps) {
  return (
    <div className="space-y-9">
      <div>
        <Verdict report={report} />
        {report.policyDescription && (
          <p className="mt-3 max-w-prose text-sm leading-relaxed text-soft [overflow-wrap:anywhere]">
            {report.policyDescription}
          </p>
        )}
        <Scope report={report} />
        {report.invariants.length === 0 && (
          <p className="mt-3 max-w-prose text-sm text-soft">
            The policy declares no invariants, so nothing was compared with what you intend.
          </p>
        )}
        {!report.complete && <Incomplete report={report} />}
      </div>
      <Requirements report={report} />
      <Findings report={report} onRule={onRule} />
    </div>
  );
}

/** Says what a policy about one family leaves out. Imported rules say it in their description. */
function Scope({ report }: { report: Report }) {
  // Reports that were saved by an earlier version do not name the family.
  const [family, other] = report.families ?? ["ipv4"];
  if (report.partial || !family || other) return null;
  return (
    <p className="mt-3 max-w-prose text-sm text-soft">
      The policy and this report are about {familyLabel[family]} only.
    </p>
  );
}

/** What the reader wants to know first, in words. */
function Verdict({ report }: { report: Report }) {
  const { invariants, rules } = report;
  const violated = invariants.filter((i) => i.status === "violated").length;
  const open = invariants.filter((i) => i.status === "inconclusive").length;
  const unused = rules.filter((r) => r.status === "unreachable").length;
  const idle = rules.filter((r) => r.status === "redundant").length;
  const allUsed = rules.every((r) => r.status === "effective" || r.status === "redundant");
  const risks = report.findings.filter((f) => f.class === "risk").length;
  return (
    <div className="verdict">
      {violated > 0 && (
        <p className="text-deny">
          {violated} of {plural(invariants.length, "invariant")} {violated === 1 ? "is" : "are"}{" "}
          violated
        </p>
      )}
      {violated === 0 && invariants.length > 0 && open === 0 && (
        <p className="text-allow">
          {invariants.length === 1
            ? "The invariant holds"
            : `All ${invariants.length} invariants hold`}
        </p>
      )}
      {open > 0 && <p className="text-warn">{plural(open, "invariant")} without an answer</p>}
      {unused > 0 && (
        <p>
          {unused} of {plural(rules.length, "rule")} {unused === 1 ? "is" : "are"} never used
          {report.partial && " for this traffic"}
        </p>
      )}
      {risks > 0 && <p>{plural(risks, "possible risk")}</p>}
      {rules.length > 0 && allUsed && (
        <p>
          {report.partial ? "Every rule for this traffic is used" : "Every rule is used"}
          {idle > 0 &&
            `, but ${idle} of ${rules.length} ${idle === 1 ? "changes" : "change"} nothing`}
        </p>
      )}
    </div>
  );
}

function Incomplete({ report }: { report: Report }) {
  return (
    <div role="status" className="mt-4 bg-warn-tint p-3 text-sm text-warn">
      <p className="font-semibold">This analysis is incomplete.</p>
      <p className="mt-1">
        {plural(report.inconclusive.length, "check")} used up the work limit without an answer.
        Missing findings do not mean that these are fine. Fewer or simpler rules need less work.
      </p>
      <details className="mt-2">
        <summary className="cursor-pointer">Checks without an answer</summary>
        <ul className="mt-1 max-h-40 list-disc overflow-y-auto pl-5">
          {report.inconclusive.map((what) => (
            <li key={what}>{what}</li>
          ))}
        </ul>
      </details>
    </div>
  );
}

const invariantStyle = { holds: "text-allow", violated: "text-deny", inconclusive: "text-warn" };

const invariantText = { holds: "holds", violated: "violated", inconclusive: "no answer" };

const resultText = {
  allowed: "All of this traffic is allowed.",
  denied: "All of this traffic is denied.",
  mixed: "Some of this traffic is allowed and some is denied.",
  inconclusive: "The work limit was reached before an answer was found.",
};

const resultWord = {
  allowed: "allowed",
  denied: "denied",
  mixed: "partly",
  inconclusive: "no answer",
};

/** More queries than this are shown with one line for each answer. */
const MANY_QUERIES = 6;

const results = ["allowed", "mixed", "denied", "inconclusive"] as const;

function Requirements({ report }: { report: Report }) {
  const { invariants, queries } = report;
  if (invariants.length + queries.length === 0) return null;
  const groups = queries.length > MANY_QUERIES ? results : [];
  return (
    <section>
      <h3 className="mb-1 font-bold">
        {[invariants.length > 0 && "Invariants", queries.length > 0 && "queries"]
          .filter(Boolean)
          .join(" and ")
          .replace(/^q/, "Q")}
      </h3>
      <div className="findings">
        {invariants.map((i) => (
          <Invariant key={`i/${i.id}`} invariant={i} report={report} />
        ))}
        {groups.map((result) => (
          <QueryGroup key={result} queries={queries.filter((q) => q.result === result)} />
        ))}
        {groups.length === 0 && queries.map((q) => <Query key={`q/${q.id}`} query={q} />)}
      </div>
    </section>
  );
}

function Line({
  word,
  style,
  id,
  children,
}: {
  word: string;
  style: string;
  id: string;
  children: ReactNode;
}) {
  return (
    <details className="finding">
      <summary>
        <span className={`w-19 shrink-0 text-[13px] font-semibold ${style}`}>{word}</span>
        <code className="min-w-0 font-semibold">{id}</code>
      </summary>
      <div className="space-y-3 pb-4 text-sm leading-relaxed sm:pl-[5.75rem]">{children}</div>
    </details>
  );
}

function Invariant({ invariant: i, report }: { invariant: InvariantResult; report: Report }) {
  return (
    <Line word={invariantText[i.status]} style={invariantStyle[i.status]} id={i.id}>
      <p>
        {i.description && <span className="block">{i.description}</span>}
        <span className="text-soft">
          This traffic must be {i.expect === "deny" ? "denied" : "allowed"}. Severity:{" "}
          {severityLabel[i.severity].toLowerCase()}.
        </span>
      </p>
      {i.evidence && (
        <PacketTrace
          evidence={i.evidence}
          rules={report.rules}
          defaultAction={report.defaultAction}
        />
      )}
    </Line>
  );
}

function QueryGroup({ queries }: { queries: QueryResult[] }) {
  const [first] = queries;
  if (!first) return null;
  return (
    <details className="finding">
      <summary>
        <span className="w-19 shrink-0 text-[13px] font-semibold">{resultWord[first.result]}</span>
        <code className="min-w-0">{queries.map((q) => q.id).join(", ")}</code>
      </summary>
      <ul className="space-y-3 pb-4 text-sm leading-relaxed sm:pl-[5.75rem]">
        {queries.map((q) => (
          <li key={q.id}>
            {q.description || <code>{q.id}</code>}
            <Example label="Allowed" packet={q.allowedExample} />
            {q.result === "mixed" && <Example label="Denied" packet={q.deniedExample} />}
          </li>
        ))}
      </ul>
    </details>
  );
}

function Query({ query: q }: { query: QueryResult }) {
  return (
    <Line word={resultWord[q.result]} style="text-ink" id={q.id}>
      {q.description && <p>{q.description}</p>}
      <p>{resultText[q.result]}</p>
      <Example label="Allowed" packet={q.allowedExample} />
      <Example label="Denied" packet={q.deniedExample} />
    </Line>
  );
}

function Example({ label, packet }: { label: string; packet: Packet | null }) {
  if (!packet) return null;
  return (
    <p className="[overflow-wrap:anywhere]">
      <span className="text-soft">{label}, for example: </span>
      <code>{describePacket(packet)}</code>
    </p>
  );
}

function groupsOf(findings: Finding[], by: "class" | "severity") {
  const all =
    by === "class"
      ? classes.map((c) => ({
          label: classLabel[c],
          findings: findings.filter((f) => f.class === c),
        }))
      : severities.map((s) => ({
          label: severityLabel[s],
          findings: findings.filter((f) => f.severity === s),
        }));
  return all.filter((g) => g.findings.length > 0);
}

function Findings({ report, onRule }: FindingProps) {
  const [by, setBy] = useState<Grouping>("rule");
  const { findings } = report;
  // Findings are sorted by severity. The first one is open, to show that there is more to see.
  const open = findings.find((f) => f.severity === "critical" || f.severity === "high");
  return (
    <section>
      <div className="mb-3 flex flex-wrap items-baseline gap-x-6 gap-y-2">
        <h3 className="font-bold">
          {findings.length === 0 ? "Rules" : `Rules and ${plural(findings.length, "finding")}`}
        </h3>
        {findings.length > 0 && (
          <fieldset className="flex flex-wrap items-center gap-x-4 text-sm">
            <legend className="sr-only">Arrange findings by</legend>
            {groupings.map((g) => (
              <label key={g.key} className="flex cursor-pointer items-center gap-1.5 py-1">
                <input
                  type="radio"
                  name="grouping"
                  checked={by === g.key}
                  onChange={() => setBy(g.key)}
                  className="accent-ink"
                />
                {g.label}
              </label>
            ))}
          </fieldset>
        )}
      </div>
      {findings.length === 0 && (
        <p className="mb-4 max-w-prose text-sm leading-relaxed text-soft">
          No check reported a problem. This covers the checks described in the documentation, for
          this policy as written. It says nothing about how your firewall was configured from it.
        </p>
      )}
      {by === "rule" ? (
        <RuleList report={report} onRule={onRule} open={open} />
      ) : (
        <div className="space-y-6">
          {groupsOf(findings, by).map((group) => (
            <section key={group.label}>
              <h4 className="mb-1 text-sm font-semibold">
                {group.label}{" "}
                <span className="font-normal tabular-nums text-soft">{group.findings.length}</span>
              </h4>
              <div className="findings">
                {group.findings.map((f) => (
                  <FindingItem
                    key={`${f.code}/${f.subject ?? ""}/${f.rules[0] ?? ""}`}
                    finding={f}
                    report={report}
                    onRule={onRule}
                    open={f === open}
                  />
                ))}
              </div>
            </section>
          ))}
        </div>
      )}
    </section>
  );
}
