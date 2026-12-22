import type { Family, ImportedPolicy } from "../api/types";
import { familyLabel } from "../lib/labels";

export interface Selection {
  family?: Family;
  chain?: string;
  inInterface?: string;
  outInterface?: string;
}

interface Props {
  imported: Omit<ImportedPolicy, "policy" | "lines" | "skipped">;
  onChange: (selection: Selection) => void;
}

/** Which family, chain and interfaces the result is about, with the other possibilities. */
export function ImportChoice({ imported, onChange }: Props) {
  const { format, family, families, chain, chains, inInterface, outInterface, interfaces } =
    imported;
  const current = { family, chain, inInterface, outInterface };
  const choice = (label: string, value: string, onSelect: (value: string) => void) => (
    <label className="flex items-center gap-2">
      <span>{label}</span>
      <select
        className="button max-w-52 font-medium"
        value={value}
        onChange={(e) => onSelect(e.target.value)}
      >
        {interfaces.map((name) => (
          <option key={name}>{name}</option>
        ))}
        {value !== "" && !interfaces.includes(value) && <option>{value}</option>}
        <option value="">any other interface</option>
      </select>
    </label>
  );
  return (
    <fieldset className="mb-6 flex flex-wrap items-center gap-x-4 gap-y-2 text-sm">
      <legend className="sr-only">What to analyze</legend>
      {families.length > 1 && (
        <label className="flex items-center gap-2">
          <span>Rules for</span>
          <select
            className="button font-medium"
            value={family}
            onChange={(e) => onChange({ family: e.target.value as Family })}
          >
            {families.map((f) => (
              <option key={f} value={f}>
                {familyLabel[f]}
              </option>
            ))}
          </select>
        </label>
      )}
      <label className="flex items-center gap-2">
        <span>New connections {format === "nftables" ? "at hook" : "in chain"}</span>
        <select
          className="button font-medium"
          value={chain}
          // The likely interfaces depend on the chain, so the server chooses them again.
          onChange={(e) => onChange({ family, chain: e.target.value })}
        >
          {chains.map((name) => (
            <option key={name}>{name}</option>
          ))}
        </select>
      </label>
      {chain.toLowerCase() !== "output" &&
        choice("arriving on", inInterface, (name) => onChange({ ...current, inInterface: name }))}
      {chain.toLowerCase() !== "input" &&
        choice("leaving on", outInterface, (name) => onChange({ ...current, outInterface: name }))}
    </fieldset>
  );
}
