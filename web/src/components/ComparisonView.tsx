import { useState } from "react";
import type { Change, Comparison, Decision } from "../api/types";
import { describePacket, familyLabel, plural } from "../lib/labels";
import { ActionTag } from "./ActionTag";
import { PacketLine } from "./PacketLine";

export type Side = "before" | "after";

interface Props {
  comparison: Comparison;
  onRule?: ((side: Side, id: string) => void) | undefined;
}

/** What the new version does differently, with newly allowed traffic first. */
export function ComparisonView({ comparison, onRule }: Props) {
  const { before, after, changes, complete, families } = comparison;
  const [family, other] = families;
  const packet = family && !other ? `${familyLabel[family]} packet` : "packet";
  const partial = before.partial || after.partial;
  const [direction, setDirection] = useState("all");
  const [certainty, setCertainty] = useState("all");
  const [search, setSearch] = useState("");
  const term = search.trim().toLowerCase();
  const filtered = changes.filter(
    (c) =>
      (direction === "all" || c.after.action === direction) &&
      (certainty === "all" || c.certain === (certainty === "certain")) &&
      (!term ||
        [
          describePacket(c.packet),
          c.before.decidedBy ?? "default action",
          c.after.decidedBy ?? "default action",
          c.before.description,
          c.after.description,
        ].some((value) => value.toLowerCase().includes(term))),
  );
  const allowed = changes.filter((c) => c.after.action === "allow");
  const denied = changes.filter((c) => c.after.action === "deny");
  return (
    <div className="space-y-9">
      <div>
        <div className="verdict">
          {changes.length > 0 ? (
            <p>
              {allowed.length} newly allowed, {denied.length} newly denied
            </p>
          ) : (
            complete && (
              <p className="text-allow">
                Both versions decide every {packet} alike{partial && " for this traffic"}
              </p>
            )
          )}
          {changes.length === 0 && !complete && <p className="text-warn">No answer</p>}
        </div>
        <p className="mt-3 max-w-prose text-sm leading-relaxed text-soft">
          {changes.length > 0
            ? "Each entry is a pair of rules, one from each version, that decide some traffic differently. The packet is an example of it."
            : complete &&
              "Names, order and number of rules may differ, but no packet of the model is treated differently."}
        </p>
        {partial && after.description && (
          <p className="mt-3 max-w-prose text-sm leading-relaxed text-soft [overflow-wrap:anywhere]">
            <span className="font-semibold">New version:</span> {after.description}
          </p>
        )}
        {!complete && (
          <div role="status" className="mt-4 bg-warn-tint p-3 text-sm text-warn">
            <p className="font-semibold">This comparison is incomplete.</p>
            <p className="mt-1">
              It used up the work limit.{" "}
              {changes.length > 0
                ? "The changes below are real, but there may be others."
                : "The versions may still differ."}
            </p>
          </div>
        )}
      </div>
      {changes.length > 0 && (
        <div className="grid gap-3 rounded-xl border border-line bg-sunken p-4 sm:grid-cols-3">
          <label className="field-label">
            Search changes
            <input
              type="search"
              className="field"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="Address, port or rule…"
            />
          </label>
          <label className="field-label">
            Decision change
            <select
              className="field"
              value={direction}
              onChange={(event) => setDirection(event.target.value)}
            >
              <option value="all">All changes</option>
              <option value="allow">Newly allowed</option>
              <option value="deny">Newly denied</option>
            </select>
          </label>
          <label className="field-label">
            Certainty
            <select
              className="field"
              value={certainty}
              onChange={(event) => setCertainty(event.target.value)}
            >
              <option value="all">All outcomes</option>
              <option value="certain">Certain</option>
              <option value="possible">Conditional</option>
            </select>
          </label>
          {filtered.length !== changes.length && (
            <p className="text-sm text-soft sm:col-span-3" role="status">
              Showing {filtered.length} of {changes.length} changes.
            </p>
          )}
        </div>
      )}
      <Changes
        title="Newly allowed"
        changes={filtered.filter((c) => c.after.action === "allow")}
        onRule={onRule}
      />
      <Changes
        title="Newly denied"
        changes={filtered.filter((c) => c.after.action === "deny")}
        onRule={onRule}
      />
    </div>
  );
}

interface ChangesProps {
  title: string;
  changes: Change[];
  onRule: Props["onRule"];
}

function Changes({ title, changes, onRule }: ChangesProps) {
  if (changes.length === 0) return null;
  return (
    <section aria-label={title}>
      <h3 className="flex items-baseline gap-3 text-base font-bold">
        {title}
        <span className="text-sm font-normal text-soft">{plural(changes.length, "change")}</span>
      </h3>
      <ul className="mt-2 divide-y divide-line border-y border-line">
        {changes.map((c) => (
          <li key={`${c.before.decidedBy}/${c.after.decidedBy}`} className="py-3.5">
            <PacketLine packet={c.packet} />
            <dl className="mt-2 grid grid-cols-[auto_auto_1fr] gap-x-4 gap-y-1.5 text-sm">
              <DecisionLine side="before" decision={c.before} onRule={onRule} />
              <DecisionLine side="after" decision={c.after} onRule={onRule} />
            </dl>
            {!c.certain && (
              <p className="mt-2 text-sm text-warn">
                Only possible: it depends on conditional rules whether this happens.
              </p>
            )}
          </li>
        ))}
      </ul>
    </section>
  );
}

const versionName = { before: "current version", after: "new version" };

interface DecisionProps {
  side: Side;
  decision: Decision;
  onRule: Props["onRule"];
}

function DecisionLine({ side, decision, onRule }: DecisionProps) {
  const { action, decidedBy, description } = decision;
  return (
    <div className="col-span-3 grid grid-cols-subgrid items-baseline">
      <dt className="text-soft">{side === "before" ? "Current" : "New"}</dt>
      <dd>
        <ActionTag action={action} />
      </dd>
      <dd className="min-w-0 [overflow-wrap:anywhere]">
        {decidedBy === null ? (
          "default action"
        ) : onRule ? (
          <button
            type="button"
            className="link text-left"
            aria-label={`Show rule ${decidedBy} in the ${versionName[side]}`}
            onClick={() => onRule(side, decidedBy)}
          >
            <code>{decidedBy}</code>
          </button>
        ) : (
          <code>{decidedBy}</code>
        )}
        {description && <span className="ml-3 text-soft">{description}</span>}
      </dd>
    </div>
  );
}
