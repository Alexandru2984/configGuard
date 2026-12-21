import misconfigured from "../../../fixtures/policies/misconfigured.json?raw";
import threeTier from "../../../fixtures/policies/three-tier.json?raw";

export interface Sample {
  key: string;
  label: string;
  text: string;
}

const blank = `{
  "schemaVersion": 1,
  "name": "My policy",
  "defaultAction": "deny",
  "zones": [],
  "rules": [],
  "invariants": []
}
`;

/** The same files that the engine's golden tests use. */
export const samples: Sample[] = [
  { key: "misconfigured", label: "Misconfigured edge firewall", text: misconfigured },
  { key: "three-tier", label: "Three-tier web application", text: threeTier },
  { key: "blank", label: "Empty policy", text: blank },
];

export function sampleText(key: string | null): string {
  return (samples.find((s) => s.key === key) ?? samples[0])?.text ?? blank;
}
