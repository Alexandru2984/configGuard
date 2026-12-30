import { useState } from "react";
import type { Family } from "../api/types";
import {
  defaultMatcher,
  type Invariant,
  numbers,
  type PolicyDocument,
  type Query,
  type Rule,
  strings,
  uniqueId,
  valuesText,
  type Zone,
} from "../lib/policy";

type Section = "rules" | "zones" | "invariants" | "queries";
interface Props {
  policy: PolicyDocument;
  onChange: (p: PolicyDocument) => void;
}

type Entry = Rule | Zone | Invariant | Query;
const isRule = (entry: Entry): entry is Rule => "action" in entry;
const isInvariant = (entry: Entry): entry is Invariant => "expect" in entry;
const actions = ["allow", "deny"] as const;
function TextField({
  label,
  value,
  onChange,
  placeholder,
}: {
  label: string;
  value: string;
  onChange: (s: string) => void;
  placeholder?: string;
}) {
  return (
    <label className="field-label">
      {label}
      <input
        className="field"
        value={value}
        onChange={(event) => onChange(event.target.value)}
        placeholder={placeholder}
      />
    </label>
  );
}
function Choice<T extends string>({
  label,
  value,
  choices,
  onChange,
}: {
  label: string;
  value: T;
  choices: readonly T[];
  onChange: (s: T) => void;
}) {
  return (
    <label className="field-label">
      {label}
      <select className="field" value={value} onChange={(e) => onChange(e.target.value as T)}>
        {choices.map((option) => (
          <option key={option} value={option}>
            {option}
          </option>
        ))}
      </select>
    </label>
  );
}
function MatcherFields({ value, onChange }: { value: Query; onChange: (q: Query) => void }) {
  return (
    <div className="grid gap-3 sm:grid-cols-2">
      <TextField
        label="Identifier"
        value={value.id}
        onChange={(id) => onChange({ ...value, id })}
      />
      <TextField
        label="Description"
        value={value.description ?? ""}
        onChange={(description) => onChange({ ...value, description })}
      />
      <TextField
        label="Protocol (comma-separated)"
        value={valuesText(value.protocol)}
        onChange={(text) => onChange({ ...value, protocol: numbers(text) })}
        placeholder="tcp, udp"
      />
      <TextField
        label="Source (address or zone:NAME)"
        value={valuesText(value.source)}
        onChange={(text) => onChange({ ...value, source: strings(text) })}
      />
      <TextField
        label="Destination (address or zone:NAME)"
        value={valuesText(value.destination)}
        onChange={(text) => onChange({ ...value, destination: strings(text) })}
      />
      <TextField
        label="Source ports (optional)"
        value={valuesText(value.sourcePorts)}
        onChange={(text) => {
          const next = { ...value };
          if (text.trim()) next.sourcePorts = numbers(text);
          else delete next.sourcePorts;
          onChange(next);
        }}
      />
      <TextField
        label="Destination ports (optional)"
        value={valuesText(value.destinationPorts)}
        onChange={(text) => {
          const next = { ...value };
          if (text.trim()) next.destinationPorts = numbers(text);
          else delete next.destinationPorts;
          onChange(next);
        }}
      />
      <p className="self-end text-xs text-soft">
        Comma-separated addresses, CIDRs or ranges. Ports require TCP or UDP.
      </p>
    </div>
  );
}

export function PolicyForm({ policy, onChange }: Props) {
  const [section, setSection] = useState<Section>("rules");
  const [selected, setSelected] = useState(0);
  const [dragged, setDragged] = useState<number | null>(null);
  const families =
    typeof policy.families === "string" ? [policy.families] : (policy.families ?? ["ipv4"]);
  const entries: Entry[] =
    section === "rules"
      ? policy.rules
      : section === "zones"
        ? (policy.zones ?? [])
        : section === "invariants"
          ? (policy.invariants ?? [])
          : (policy.queries ?? []);
  const occurrences = new Map<string, number>();
  const keyed = entries.map((entry) => {
    const id = "id" in entry ? entry.id : entry.name;
    const occurrence = (occurrences.get(id) ?? 0) + 1;
    occurrences.set(id, occurrence);
    return { entry, key: `${id}/${occurrence}` };
  });
  const index = Math.min(selected, Math.max(0, entries.length - 1));
  const current = entries[index];
  const title = { rules: "Rules", zones: "Zones", invariants: "Invariants", queries: "Queries" }[
    section
  ];
  function update(value: Rule | Zone | Invariant | Query) {
    if (section === "rules")
      onChange({
        ...policy,
        rules: policy.rules.map((r, i) => (i === index ? (value as Rule) : r)),
      });
    else if (section === "zones")
      onChange({
        ...policy,
        zones: (policy.zones ?? []).map((r, i) => (i === index ? (value as Zone) : r)),
      });
    else if (section === "invariants")
      onChange({
        ...policy,
        invariants: (policy.invariants ?? []).map((r, i) =>
          i === index ? (value as Invariant) : r,
        ),
      });
    else
      onChange({
        ...policy,
        queries: (policy.queries ?? []).map((r, i) => (i === index ? (value as Query) : r)),
      });
  }
  function add() {
    const ids = entries.map((e) => ("id" in e ? e.id : e.name));
    if (section === "rules")
      onChange({
        ...policy,
        rules: [...policy.rules, { ...defaultMatcher, id: uniqueId("rule", ids), action: "deny" }],
      });
    else if (section === "zones")
      onChange({
        ...policy,
        zones: [
          ...(policy.zones ?? []),
          { name: uniqueId("zone", ids), addresses: "any", trust: "restricted" },
        ],
      });
    else if (section === "invariants")
      onChange({
        ...policy,
        invariants: [
          ...(policy.invariants ?? []),
          { ...defaultMatcher, id: uniqueId("invariant", ids), expect: "deny", severity: "high" },
        ],
      });
    else
      onChange({
        ...policy,
        queries: [...(policy.queries ?? []), { ...defaultMatcher, id: uniqueId("query", ids) }],
      });
    setSelected(entries.length);
  }
  function remove() {
    if (section === "rules")
      onChange({ ...policy, rules: policy.rules.filter((_, i) => i !== index) });
    else if (section === "zones")
      onChange({ ...policy, zones: (policy.zones ?? []).filter((_, i) => i !== index) });
    else if (section === "invariants")
      onChange({ ...policy, invariants: (policy.invariants ?? []).filter((_, i) => i !== index) });
    else onChange({ ...policy, queries: (policy.queries ?? []).filter((_, i) => i !== index) });
  }
  function move(from: number, to: number) {
    if (
      section !== "rules" ||
      from === to ||
      from < 0 ||
      to < 0 ||
      from >= policy.rules.length ||
      to >= policy.rules.length
    )
      return;
    const rules = [...policy.rules];
    const [rule] = rules.splice(from, 1);
    if (!rule) return;
    rules.splice(to, 0, rule);
    onChange({ ...policy, rules });
    setSelected(to);
    setDragged(null);
  }
  const max = { rules: 1000, zones: 64, invariants: 64, queries: 32 }[section];
  return (
    <div className="space-y-5">
      <div className="grid gap-3 sm:grid-cols-2">
        <TextField
          label="Policy name"
          value={policy.name}
          onChange={(name) => onChange({ ...policy, name })}
        />
        <Choice
          label="Default action"
          value={policy.defaultAction}
          choices={actions}
          onChange={(defaultAction) => onChange({ ...policy, defaultAction })}
        />
        <TextField
          label="Policy description"
          value={policy.description ?? ""}
          onChange={(description) => onChange({ ...policy, description })}
        />
        <fieldset className="flex flex-wrap items-center gap-3">
          <legend className="text-sm font-semibold">Address families</legend>
          {(["ipv4", "ipv6"] as Family[]).map((f) => (
            <label key={f} className="flex gap-2">
              <input
                type="checkbox"
                checked={families.includes(f)}
                disabled={families.length === 1 && families.includes(f)}
                onChange={(e) =>
                  onChange({
                    ...policy,
                    families: e.target.checked ? [...families, f] : families.filter((x) => x !== f),
                  })
                }
              />
              {f.toUpperCase()}
            </label>
          ))}
        </fieldset>
      </div>
      {policy.partial && (
        <p className="rounded border border-warn bg-warn-tint p-3 text-sm text-warn">
          This policy describes a partial firewall scope. Its scope is preserved when editing.
        </p>
      )}
      <fieldset className="flex flex-wrap gap-2">
        <legend className="sr-only">Policy sections</legend>
        {(["rules", "zones", "invariants", "queries"] as Section[]).map((s) => (
          <button
            type="button"
            className={`button ${s === section ? "button-primary" : ""}`}
            aria-pressed={section === s}
            key={s}
            onClick={() => {
              setSection(s);
              setSelected(0);
              setDragged(null);
            }}
          >
            {s[0]?.toUpperCase() + s.slice(1)} ({(policy[s] ?? []).length})
          </button>
        ))}
      </fieldset>
      <div className="grid gap-4 lg:grid-cols-[minmax(12rem,0.65fr)_minmax(0,1.35fr)]">
        <div className="min-w-0 rounded-lg border border-line bg-page p-3">
          <div className="flex items-center justify-between gap-2">
            <h3 className="font-bold">{title}</h3>
            <button type="button" className="button" disabled={entries.length >= max} onClick={add}>
              Add {section === "rules" ? "rule" : section.slice(0, -1)}
            </button>
          </div>
          <ul className="mt-3 max-h-80 space-y-1 overflow-y-auto" aria-label={title}>
            {keyed.map(({ entry, key }, i) => (
              <li key={key}>
                <button
                  type="button"
                  className={`flex w-full items-center gap-2 rounded-md p-2 text-left text-sm ${index === i ? "bg-sunken font-semibold" : "hover:bg-sunken"}`}
                  aria-current={index === i ? "true" : undefined}
                  draggable={section === "rules"}
                  onDragStart={(e) => {
                    setDragged(i);
                    e.dataTransfer.effectAllowed = "move";
                    e.dataTransfer.setData("text/plain", String(i));
                  }}
                  onDragEnd={() => setDragged(null)}
                  onDragOver={(e) => {
                    if (dragged !== null) e.preventDefault();
                  }}
                  onDrop={(e) => {
                    e.preventDefault();
                    if (dragged !== null) move(dragged, i);
                  }}
                  onClick={() => setSelected(i)}
                >
                  <span className="text-xs tabular-nums text-soft">{i + 1}</span>
                  <code className="min-w-0 flex-1">{"id" in entry ? entry.id : entry.name}</code>
                  {isRule(entry) && (
                    <span className={entry.action === "allow" ? "text-allow" : "text-deny"}>
                      {entry.action}
                    </span>
                  )}
                </button>
              </li>
            ))}
          </ul>
          {entries.length === 0 && (
            <p className="mt-3 text-sm text-soft">Add an entry to start editing.</p>
          )}
          {section === "rules" && entries.length > 0 && (
            <p className="mt-2 text-xs text-soft">
              Drag a rule to reorder it, or use the move buttons.
            </p>
          )}
        </div>
        {current && (
          <div className="min-w-0 space-y-3 rounded-lg border border-line bg-surface p-4">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="mr-auto font-bold">
                Edit {section === "rules" ? "rule" : section.slice(0, -1)}
              </h3>
              {section === "rules" && (
                <>
                  <button
                    type="button"
                    className="button"
                    disabled={index === 0}
                    onClick={() => move(index, index - 1)}
                  >
                    Move up
                  </button>
                  <button
                    type="button"
                    className="button"
                    disabled={index === entries.length - 1}
                    onClick={() => move(index, index + 1)}
                  >
                    Move down
                  </button>
                </>
              )}
              <button type="button" className="button text-deny" onClick={remove}>
                Remove
              </button>
            </div>
            {"trust" in current ? (
              <div className="grid gap-3 sm:grid-cols-2">
                <TextField
                  label="Zone name"
                  value={current.name}
                  onChange={(name) => update({ ...current, name })}
                />
                <Choice
                  label="Trust"
                  value={current.trust}
                  choices={["untrusted", "restricted", "trusted"] as const}
                  onChange={(trust) => update({ ...current, trust })}
                />
                <TextField
                  label="Addresses"
                  value={valuesText(current.addresses)}
                  onChange={(text) => update({ ...current, addresses: strings(text) })}
                />
              </div>
            ) : (
              <>
                <MatcherFields
                  value={current}
                  onChange={(matcher) => update({ ...current, ...matcher })}
                />
                {isRule(current) && (
                  <>
                    <Choice
                      label="Rule action"
                      value={current.action}
                      choices={actions}
                      onChange={(action) => update({ ...current, action })}
                    />
                    <label className="flex items-center gap-2 text-sm">
                      <input
                        type="checkbox"
                        checked={current.conditional ?? false}
                        onChange={(e) => {
                          const next = { ...current, conditional: e.target.checked };
                          if (!e.target.checked) delete next.condition;
                          update(next);
                        }}
                      />
                      Conditional rule
                    </label>
                    {current.conditional && (
                      <TextField
                        label="Condition (outside model)"
                        value={current.condition ?? ""}
                        onChange={(condition) => update({ ...current, condition })}
                      />
                    )}
                  </>
                )}
                {isInvariant(current) && (
                  <>
                    <Choice
                      label="Required action"
                      value={current.expect}
                      choices={actions}
                      onChange={(expect) => update({ ...current, expect })}
                    />
                    <Choice
                      label="Violation severity"
                      value={current.severity ?? "high"}
                      choices={["low", "medium", "high", "critical"] as const}
                      onChange={(severity) => update({ ...current, severity })}
                    />
                  </>
                )}
              </>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
