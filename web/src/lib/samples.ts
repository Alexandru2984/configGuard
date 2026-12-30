import securityGroups from "../../../fixtures/aws/security-groups.json?raw";
import azure from "../../../fixtures/azure/nsg.json?raw";
import serverNext from "../../../fixtures/comparisons/server-next.rules?raw";
import threeTierNext from "../../../fixtures/comparisons/three-tier-next.json?raw";
import threeTierReordered from "../../../fixtures/comparisons/three-tier-reordered.json?raw";
import firewalld from "../../../fixtures/firewalld/public.txt?raw";
import server from "../../../fixtures/iptables/server.rules?raw";
import server6 from "../../../fixtures/iptables/server6.rules?raw";
import nftables from "../../../fixtures/nftables/server.nft?raw";
import dualStack from "../../../fixtures/policies/dual-stack.json?raw";
import misconfigured from "../../../fixtures/policies/misconfigured.json?raw";
import threeTier from "../../../fixtures/policies/three-tier.json?raw";
import ufw from "../../../fixtures/ufw/status.txt?raw";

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
  { key: "iptables", label: "iptables rules of a server", text: server + server6 },
  { key: "nftables", label: "nftables rules of a server", text: nftables },
  { key: "aws", label: "AWS security groups", text: securityGroups },
  { key: "ufw", label: "UFW status", text: ufw },
  { key: "firewalld", label: "firewalld zone", text: firewalld },
  { key: "azure", label: "Azure network security group", text: azure },
  { key: "dual-stack", label: "Web server with IPv4 and IPv6", text: dualStack },
  { key: "blank", label: "Empty policy", text: blank },
];

/** The text to start with. "none" leaves the editor empty, for pasting. */
export function sampleText(key: string | null): string {
  if (key === "none") return "";
  return (samples.find((s) => s.key === key) ?? samples[0])?.text ?? blank;
}

export interface VersionPair {
  key: string;
  label: string;
  before: string;
  after: string;
}

export const versionPairs: VersionPair[] = [
  { key: "iptables", label: "iptables rules, edited", before: server, after: serverNext },
  {
    key: "three-tier",
    label: "Policy with a wider network",
    before: threeTier,
    after: threeTierNext,
  },
  {
    key: "reordered",
    label: "Policy written differently",
    before: threeTier,
    after: threeTierReordered,
  },
];

/** The versions to start with. "none" leaves both editors empty. */
export function versionPair(key: string | null): { before: string; after: string } {
  const empty = { before: "", after: "" };
  if (key === "none") return empty;
  return versionPairs.find((p) => p.key === key) ?? versionPairs[0] ?? empty;
}
