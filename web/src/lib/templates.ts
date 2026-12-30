import dualStack from "../../../fixtures/policies/dual-stack.json?raw";
import threeTier from "../../../fixtures/policies/three-tier.json?raw";
import database from "../../../fixtures/templates/database.json?raw";
import dmz from "../../../fixtures/templates/dmz.json?raw";
import docker from "../../../fixtures/templates/docker.json?raw";
import vpn from "../../../fixtures/templates/vpn.json?raw";
import vps from "../../../fixtures/templates/vps.json?raw";
import type { Sample } from "./samples";
export const templates: Sample[] = [
  { key: "vps", label: "VPS · restricted SSH", text: vps },
  { key: "docker", label: "Docker · application and database", text: docker },
  { key: "dmz", label: "DMZ · segmented network", text: dmz },
  { key: "database", label: "Database · restricted clients", text: database },
  { key: "vpn", label: "VPN · protected management", text: vpn },
  { key: "three-tier", label: "Three-tier application", text: threeTier },
  { key: "dual-stack", label: "Dual-stack web server", text: dualStack },
];
