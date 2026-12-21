import server from "../../../fixtures/iptables/server.rules?raw";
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

/** The same files that the tests of the engine use. */
export const samples: Sample[] = [
  { key: "misconfigured", label: "Misconfigured edge firewall", text: misconfigured },
  { key: "three-tier", label: "Three-tier web application", text: threeTier },
  { key: "iptables", label: "iptables rules of a server", text: server },
  { key: "blank", label: "Empty policy", text: blank },
];

/** The text to start with. "none" leaves the editor empty, for pasting. */
export function sampleText(key: string | null): string {
  if (key === "none") return "";
  return (samples.find((s) => s.key === key) ?? samples[0])?.text ?? blank;
}
