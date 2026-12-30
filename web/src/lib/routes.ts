export const SITE_URL = "https://config.micutu.com";

interface PageMetadata {
  title: string;
  description: string;
  indexable: boolean;
}

const pages: Record<string, PageMetadata> = {
  "/": {
    title: "ConfigGuard — Firewall policy analyzer",
    description:
      "Analyze iptables, nftables, UFW, firewalld, AWS security groups and Azure NSGs with Lean 4. Explore reachability, detect shadowed rules and test firewall changes.",
    indexable: true,
  },
  "/analyze": {
    title: "Analyze firewall rules | ConfigGuard",
    description:
      "Find unreachable and redundant firewall rules, isolation violations and exposed services. Explore IPv4 and IPv6 traffic and verify rule cleanup.",
    indexable: true,
  },
  "/studio": {
    title: "Visual firewall policy editor | ConfigGuard",
    description:
      "Build firewall policies, visualize zone reachability, compare local versions and run regression suites with the Lean engine.",
    indexable: true,
  },
  "/compare": {
    title: "Compare firewall policies | ConfigGuard",
    description:
      "Compare two firewall policies and see precisely which modeled traffic is newly allowed or denied before deploying changes.",
    indexable: true,
  },
  "/docs": {
    title: "Firewall policy documentation | ConfigGuard",
    description:
      "Learn ConfigGuard policy syntax, address families, invariants, queries, rule evaluation and the limits of formal verification.",
    indexable: true,
  },
  "/offline": {
    title: "Offline firewall policy analysis | ConfigGuard",
    description:
      "Run the native Lean policy engine and visual studio on your own computer without internet access.",
    indexable: true,
  },
  "/privacy": {
    title: "Privacy | ConfigGuard",
    description:
      "How ConfigGuard processes firewall policy documents, saved reports, request logs and browser storage.",
    indexable: true,
  },
  "/report": {
    title: "Saved report | ConfigGuard",
    description: "Open a private ConfigGuard analysis report using its secret link.",
    indexable: false,
  },
};

const notFound = {
  title: "Page not found | ConfigGuard",
  description: "This ConfigGuard page does not exist.",
  indexable: false,
};

export const pagePaths = Object.keys(pages);
export function metadata(path: string): PageMetadata {
  return Object.hasOwn(pages, path) ? (pages[path] ?? notFound) : notFound;
}
