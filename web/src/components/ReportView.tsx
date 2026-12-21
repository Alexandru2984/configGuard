import { type ReactNode, useId, useState } from "react";
import type { Finding, Packet, Report, RuleStatus } from "../api/types";
import {
  classes,
  classLabel,
  describePacket,
  plural,
  severities,
  severityLabel,
} from "../lib/labels";
import { ActionTag } from "./ActionTag";
import { FindingCard } from "./FindingCard";
import { PacketTrace } from "./PacketTrace";
import { SeverityTag } from "./SeverityTag";

type Tab = "findings" | "requirements" | "rules";
type Grouping = "class" | "severity";

interface Group {
  label: string;
  findings: Finding[];
}

function groupsOf(findings: Finding[], by: Grouping): Group[] {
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

interface Props {
  report: Report;
  onRule?: ((id: string) => void) | undefined;
}

export function ReportView({ report, onRule }: Props) {
  const [tab, setTab] = useState<Tab>("findings");
  const id = useId();
  const requirements = report.invariants.length + report.queries.length;
  const tabs: { key: Tab; label: string; count: number }[] = [
    { key: "findings", label: "Findings", count: report.findings.length },
    { key: "requirements", label: "Invariants and queries", count: requirements },
    { key: "rules", label: "Rules", count: report.rules.length },
  ];

  function move(step: number) {
    const index = tabs.findIndex((t) => t.key === tab);
    const next = tabs[(index + step + tabs.length) % tabs.length];
    if (!next) return;
    setTab(next.key);
    document.getElementById(`${id}-${next.key}`)?.focus();
  }

  return (
    <div>
      {!report.complete && <Incomplete report={report} />}
      <div
        role="tablist"
        aria-label="Report"
        className="flex gap-1 overflow-x-auto border-b border-line"
      >
        {tabs.map((t) => (
          <button
            key={t.key}
            id={`${id}-${t.key}`}
            type="button"
            role="tab"
            aria-selected={tab === t.key}
            aria-controls={`${id}-panel`}
            tabIndex={tab === t.key ? 0 : -1}
            onClick={() => setTab(t.key)}
            onKeyDown={(e) => {
              if (e.key === "ArrowRight") move(1);
              if (e.key === "ArrowLeft") move(-1);
            }}
            className={`whitespace-nowrap border-b-2 px-3 py-2 text-sm font-semibold focus-visible:-outline-offset-2 ${
              tab === t.key
                ? "border-accent text-ink"
                : "border-transparent text-soft hover:text-ink"
            }`}
          >
            {t.label} <span className="font-normal tabular-nums text-soft">{t.count}</span>
          </button>
        ))}
      </div>
      <div id={`${id}-panel`} role="tabpanel" aria-labelledby={`${id}-${tab}`} className="pt-4">
        {tab === "findings" && <Findings report={report} onRule={onRule} />}
        {tab === "requirements" && <Requirements report={report} />}
        {tab === "rules" && <Rules report={report} onRule={onRule} />}
      </div>
    </div>
  );
}

function Incomplete({ report }: { report: Report }) {
  return (
    <div role="status" className="mb-4 rounded-md bg-warn-tint p-3 text-sm text-warn">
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

function Findings({ report, onRule }: Props) {
  const [by, setBy] = useState<Grouping>("class");
  if (report.findings.length === 0) {
    return (
      <Empty title={report.complete ? "Nothing found" : "No findings so far"}>
        No check reported a problem. This covers the checks described in the documentation, for this
        policy as written. It says nothing about how your firewall was configured from it.
      </Empty>
    );
  }
  return (
    <>
      <fieldset className="mb-4 flex items-center gap-3 text-sm">
        <legend className="sr-only">Group findings by</legend>
        <span aria-hidden="true" className="text-soft">
          Group by
        </span>
        {(["class", "severity"] as const).map((g) => (
          <label key={g} className="flex cursor-pointer items-center gap-1.5">
            <input
              type="radio"
              name="grouping"
              checked={by === g}
              onChange={() => setBy(g)}
              className="accent-accent"
            />
            {g === "class" ? "Category" : "Severity"}
          </label>
        ))}
      </fieldset>
      <div className="space-y-6">
        {groupsOf(report.findings, by).map((group) => (
          <section key={group.label}>
            <h3 className="mb-2 font-semibold">
              {group.label}{" "}
              <span className="font-normal tabular-nums text-soft">{group.findings.length}</span>
            </h3>
            <div className="space-y-3">
              {group.findings.map((f) => (
                <FindingCard
                  key={`${f.code}/${f.subject ?? ""}/${f.rules[0] ?? ""}`}
                  finding={f}
                  report={report}
                  onRule={onRule}
                />
              ))}
            </div>
          </section>
        ))}
      </div>
    </>
  );
}

const statusStyle = {
  holds: "bg-allow-tint text-allow",
  violated: "bg-deny-tint text-deny",
  inconclusive: "bg-warn-tint text-warn",
};

const resultText = {
  allowed: "All of this traffic is allowed.",
  denied: "All of this traffic is denied.",
  mixed: "Some of this traffic is allowed and some is denied.",
  inconclusive: "The work limit was reached before an answer was found.",
};

function Requirements({ report }: { report: Report }) {
  if (report.invariants.length + report.queries.length === 0) {
    return (
      <Empty title="No invariants or queries">
        Add <code>invariants</code> to the policy to state which traffic must always be allowed or
        denied, and <code>queries</code> to ask what happens to certain traffic.
      </Empty>
    );
  }
  return (
    <div className="space-y-6">
      {report.invariants.length > 0 && (
        <section>
          <h3 className="mb-2 font-semibold">Invariants</h3>
          <ul className="space-y-3">
            {report.invariants.map((i) => (
              <li key={i.id} className="rounded-lg border border-line bg-panel p-4">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`rounded px-1.5 py-0.5 text-xs font-semibold ${statusStyle[i.status]}`}
                  >
                    {i.status}
                  </span>
                  <code className="font-semibold">{i.id}</code>
                  <SeverityTag severity={i.severity} />
                </div>
                <p className="mt-2 text-sm">
                  {i.description ||
                    `This traffic must be ${i.expect === "deny" ? "denied" : "allowed"}.`}
                </p>
                {i.evidence && (
                  <div className="mt-3">
                    <PacketTrace
                      evidence={i.evidence}
                      rules={report.rules}
                      defaultAction={report.defaultAction}
                    />
                  </div>
                )}
              </li>
            ))}
          </ul>
        </section>
      )}
      {report.queries.length > 0 && (
        <section>
          <h3 className="mb-2 font-semibold">Queries</h3>
          <ul className="space-y-3">
            {report.queries.map((q) => (
              <li key={q.id} className="rounded-lg border border-line bg-panel p-4 text-sm">
                <code className="font-semibold">{q.id}</code>
                {q.description && <p className="mt-1 text-soft">{q.description}</p>}
                <p className="mt-2">{resultText[q.result]}</p>
                <Example label="Allowed" packet={q.allowedExample} />
                <Example label="Denied" packet={q.deniedExample} />
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}

function Example({ label, packet }: { label: string; packet: Packet | null }) {
  if (!packet) return null;
  return (
    <p className="mt-1 [overflow-wrap:anywhere]">
      <span className="text-soft">{label}, for example: </span>
      <code>{describePacket(packet)}</code>
    </p>
  );
}

const ruleStatus: Record<RuleStatus, { label: string; style: string }> = {
  effective: { label: "in effect", style: "text-soft" },
  unreachable: { label: "never used", style: "font-semibold text-deny" },
  redundant: { label: "redundant", style: "font-semibold text-note" },
  inconclusive: { label: "not determined", style: "font-semibold text-warn" },
};

function Rules({ report, onRule }: Props) {
  return (
    <div className="overflow-x-auto rounded-lg border border-line bg-panel">
      <table className="w-full text-left text-sm">
        <caption className="sr-only">Rules in evaluation order</caption>
        <thead className="border-b border-line text-soft">
          <tr>
            <th scope="col" className="w-12 px-3 py-2 text-right font-semibold">
              #
            </th>
            <th scope="col" className="px-3 py-2 font-semibold">
              Rule
            </th>
            <th scope="col" className="px-3 py-2 font-semibold">
              Action
            </th>
            <th scope="col" className="px-3 py-2 font-semibold">
              Status
            </th>
          </tr>
        </thead>
        <tbody>
          {report.rules.map((r, i) => (
            <tr key={r.id} className="border-b border-line align-baseline">
              <td className="px-3 py-2 text-right font-mono text-xs tabular-nums text-soft">
                {i + 1}
              </td>
              <td className="px-3 py-2">
                {onRule ? (
                  <button
                    type="button"
                    className="text-left hover:underline"
                    onClick={() => onRule(r.id)}
                    aria-label={`Show rule ${r.id} in the editor`}
                  >
                    <code>{r.id}</code>
                  </button>
                ) : (
                  <code>{r.id}</code>
                )}
                {r.description && <p className="text-soft">{r.description}</p>}
              </td>
              <td className="px-3 py-2">
                <ActionTag action={r.action} />
              </td>
              <td className={`whitespace-nowrap px-3 py-2 ${ruleStatus[r.status].style}`}>
                {ruleStatus[r.status].label}
              </td>
            </tr>
          ))}
          <tr className="align-baseline">
            <td />
            <td className="px-3 py-2 text-soft">Everything else (default action)</td>
            <td className="px-3 py-2">
              <ActionTag action={report.defaultAction} />
            </td>
            <td />
          </tr>
        </tbody>
      </table>
    </div>
  );
}

function Empty({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="rounded-lg border border-dashed border-line p-6">
      <h3 className="font-semibold">{title}</h3>
      <p className="mt-1 max-w-prose text-sm leading-relaxed text-soft">{children}</p>
    </div>
  );
}
