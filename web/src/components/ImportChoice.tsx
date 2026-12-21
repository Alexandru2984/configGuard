import type { ImportedPolicy } from "../api/types";

export interface Selection {
  chain?: string;
  inInterface?: string;
  outInterface?: string;
}

interface Props {
  imported: Omit<ImportedPolicy, "policy" | "lines" | "skipped">;
  onChange: (selection: Selection) => void;
}

/** Which chain and interfaces the result is about, with the other possibilities. */
export function ImportChoice({ imported, onChange }: Props) {
  const { chain, chains, inInterface, outInterface, interfaces } = imported;
  const current = { chain, inInterface, outInterface };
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
      <label className="flex items-center gap-2">
        <span>New connections in chain</span>
        <select
          className="button font-medium"
          value={chain}
          // The likely interfaces depend on the chain, so the server chooses them again.
          onChange={(e) => onChange({ chain: e.target.value })}
        >
          {chains.map((name) => (
            <option key={name}>{name}</option>
          ))}
        </select>
      </label>
      {chain !== "OUTPUT" &&
        choice("arriving on", inInterface, (name) => onChange({ ...current, inInterface: name }))}
      {chain !== "INPUT" &&
        choice("leaving on", outInterface, (name) => onChange({ ...current, outInterface: name }))}
    </fieldset>
  );
}
