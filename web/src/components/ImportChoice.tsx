import type { Family, ImportedPolicy } from "../api/types";
import { familyLabel } from "../lib/labels";

export interface Selection {
  family?: Family;
  chain?: string;
  inInterface?: string;
  outInterface?: string;
  /** The identifiers of AWS security groups. */
  groups?: string[];
}

type Choices = Omit<ImportedPolicy, "policy" | "lines" | "skipped">;

interface Props {
  imported: Choices;
  onChange: (selection: Selection) => void;
}

interface ChoiceProps {
  label: string;
  value: string;
  options: { value: string; label: string }[];
  onSelect: (value: string) => void;
}

function Choice({ label, value, options, onSelect }: ChoiceProps) {
  return (
    <label className="flex items-center gap-2">
      <span>{label}</span>
      <select
        className="button max-w-52 font-medium"
        value={value}
        onChange={(e) => onSelect(e.target.value)}
      >
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </label>
  );
}

const plain = (value: string) => ({ value, label: value });

/** What the result is about, with the other possibilities. */
export function ImportChoice({ imported, onChange }: Props) {
  const { format, family, families, chain } = imported;
  const isAws = format === "aws-security-groups";
  const isLinux = format === "iptables" || format === "nftables";
  return (
    <fieldset className="mb-6 flex flex-wrap items-center gap-x-4 gap-y-2 text-sm">
      <legend className="sr-only">What to analyze</legend>
      {families.length > 1 && (
        <Choice
          label="Rules for"
          value={family}
          options={families.map((f) => ({ value: f, label: familyLabel[f] }))}
          onSelect={(value) => {
            const next = value as Family;
            onChange(
              isAws
                ? { family: next, chain, groups: imported.groups }
                : isLinux
                  ? { family: next }
                  : { family: next, chain },
            );
          }}
        />
      )}
      {isAws ? (
        <GroupChoice imported={imported} onChange={onChange} />
      ) : isLinux ? (
        <InterfaceChoice imported={imported} onChange={onChange} />
      ) : (
        <Choice
          label="New connections"
          value={chain}
          options={imported.chains.map(plain)}
          onSelect={(value) => onChange({ family, chain: value })}
        />
      )}
    </fieldset>
  );
}

function InterfaceChoice({ imported, onChange }: Props) {
  const { format, family, chain, chains, inInterface, outInterface, interfaces } = imported;
  const current = { family, chain, inInterface, outInterface };
  const options = (value: string) => [
    ...[...new Set([...interfaces, value])].filter((name) => name !== "").map(plain),
    { value: "", label: "any other interface" },
  ];
  return (
    <>
      <Choice
        label={`New connections ${format === "nftables" ? "at hook" : "in chain"}`}
        value={chain}
        options={chains.map(plain)}
        // The likely interfaces depend on the chain, so the server chooses them again.
        onSelect={(value) => onChange({ family, chain: value })}
      />
      {chain.toLowerCase() !== "output" && (
        <Choice
          label="arriving on"
          value={inInterface}
          options={options(inInterface)}
          onSelect={(name) => onChange({ ...current, inInterface: name })}
        />
      )}
      {chain.toLowerCase() !== "input" && (
        <Choice
          label="leaving on"
          value={outInterface}
          options={options(outInterface)}
          onSelect={(name) => onChange({ ...current, outInterface: name })}
        />
      )}
    </>
  );
}

/** The groups of one resource, whose rules add up. */
function GroupChoice({ imported, onChange }: Props) {
  const { family, chain, chains, groups, availableGroups } = imported;
  const current = { family, chain, groups };
  const names = availableGroups.map((g) => g.name);
  /** Names are only unique within a VPC. */
  const label = ({ id, name }: { id: string; name: string }) =>
    names.indexOf(name) === names.lastIndexOf(name) ? name : `${name} (${id})`;
  const [first, ...others] = groups;
  const free = availableGroups.filter((g) => !groups.includes(g.id));
  return (
    <>
      <Choice
        label="New connections"
        value={chain}
        options={chains.map(plain)}
        onSelect={(value) => onChange({ ...current, chain: value })}
      />
      <Choice
        label="of a resource with group"
        value={first ?? ""}
        options={availableGroups
          .filter((g) => !others.includes(g.id))
          .map((g) => ({ value: g.id, label: label(g) }))}
        onSelect={(id) => onChange({ ...current, groups: [id, ...others] })}
      />
      {availableGroups
        .filter((g) => others.includes(g.id))
        .map((g) => (
          <button
            key={g.id}
            type="button"
            className="button font-medium"
            aria-label={`Remove group ${label(g)}`}
            onClick={() => onChange({ ...current, groups: groups.filter((id) => id !== g.id) })}
          >
            <span className="max-w-40 truncate">{label(g)}</span> <span aria-hidden="true">×</span>
          </button>
        ))}
      {free.length > 0 && (
        <Choice
          label="and"
          value=""
          options={[
            { value: "", label: "no other group" },
            ...free.map((g) => ({ value: g.id, label: label(g) })),
          ]}
          onSelect={(id) => onChange({ ...current, groups: [...groups, id] })}
        />
      )}
    </>
  );
}
