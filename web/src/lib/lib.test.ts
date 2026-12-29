import { EditorState } from "@codemirror/state";
import { describe, expect, it } from "vitest";
import misconfigured from "../../../fixtures/expected/misconfigured.json";
import type { Evidence, Report, RuleResult } from "../api/types";
import { annotate, foldQuiet, ruleBehind } from "./annotate";
import { reportText } from "./download";
import { describePacket, ruleNumbers } from "./labels";
import { language, locateById, locatePointer } from "./locate";
import { chainIn, ruleFormat } from "./rules";
import { sampleText } from "./samples";
import { traceOf } from "./trace";

const report = misconfigured as unknown as Report;

describe("ruleFormat", () => {
  it.each([
    ["iptables-save", sampleText("iptables"), "iptables"],
    ["iptables -S", "-P INPUT ACCEPT\n-A INPUT -j DROP\n", "iptables"],
    ["counters", "[1:2] -A INPUT -j DROP", "iptables"],
    ["nft list ruleset", sampleText("nftables"), "nftables"],
    ["a warning before the table", "# Warning: managed\ntable ip nat {\n}\n", "nftables"],
    ["a table without a family", "table filter {\n}\n", "nftables"],
    ["a file for nft", "#!/usr/sbin/nft -f\n\ndefine wan = eth0\n", "nftables"],
    ["Windows line ends", "*filter\r\n:INPUT DROP\r\n", "iptables"],
    ["aws ec2 describe-security-groups", sampleText("aws"), "aws-security-groups"],
    ["its compact form", '{"SecurityGroups":[]}', "aws-security-groups"],
    ["the same words inside of a policy", '{"name": "a", "x": {"SecurityGroups": []}}', null],
    ["a policy", sampleText("misconfigured"), null],
    ["a rule inside of a policy", '{\n  "description": "-A INPUT -j DROP"\n}', null],
    ["a table inside of a policy", '{\n  "description": "table inet filter {"\n}', null],
    ["nothing", "", null],
  ])("recognizes %s", (_, text, expected) => {
    expect(ruleFormat(text)).toBe(expected);
  });

  it("finds the same traffic in the other format", () => {
    expect(chainIn("nftables", "FORWARD")).toBe("forward");
    expect(chainIn("iptables", "input")).toBe("INPUT");
    expect(chainIn("aws-security-groups", "INPUT")).toBe("inbound");
    expect(chainIn("aws-security-groups", "outbound")).toBe("outbound");
    expect(chainIn("aws-security-groups", "FORWARD")).toBe("forward");
    expect(chainIn("iptables", "outbound")).toBe("OUTPUT");
    expect(chainIn("nftables", "inbound")).toBe("input");
  });
});

describe("traceOf", () => {
  const rules: RuleResult[] = ["a", "b", "c", "d", "e", "f"].map((id) => ({
    id,
    description: "",
    action: "allow",
    conditional: false,
    status: "effective",
  }));
  const evidence = (decidedBy: string | null): Evidence => ({
    packet: {
      protocol: "icmp",
      source: "1.1.1.1",
      sourcePort: null,
      destination: "2.2.2.2",
      destinationPort: null,
    },
    action: "allow",
    decidedBy,
  });

  it("lists the nearest skipped rules and counts the others", () => {
    const trace = traceOf(evidence("e"), rules, 3);
    expect(trace.skipped.map((s) => [s.position, s.id])).toEqual([
      [2, "b"],
      [3, "c"],
      [4, "d"],
    ]);
    expect(trace).toMatchObject({
      hidden: 1,
      later: [{ position: 6, id: "f" }],
      decision: { position: 5, id: "e" },
    });
  });

  it("goes through every rule when the default action decides", () => {
    expect(traceOf(evidence(null), rules, 2)).toMatchObject({
      hidden: 4,
      later: [],
      decision: null,
    });
  });

  it("has nothing to skip when the first rule decides", () => {
    const trace = traceOf(evidence("a"), rules);
    expect(trace).toMatchObject({ skipped: [], hidden: 0 });
    expect(trace.later).toHaveLength(5);
  });
});

describe("annotate", () => {
  const annotated = annotate(report);

  it("attaches every finding exactly once", () => {
    const attached = annotated.rules.flatMap((r) => r.findings);
    const all = [...attached, ...annotated.byDefault, ...annotated.general];
    expect(all).toHaveLength(report.findings.length);
    expect(new Set(all)).toEqual(new Set(report.findings));
  });

  it("leads to the rule that causes the findings", () => {
    expect(annotated.rules.map((r) => r.findings.length)).toEqual([4, 0, 4, 0, 0, 0, 0, 1]);
  });

  it("names the rules that cover an unused one", () => {
    expect(annotated.rules.map((r) => r.coveredBy)).toEqual([[], [1], [], [3], [3], [1], [], []]);
  });

  it("separates the default action from the policy as a whole", () => {
    const [first] = report.findings;
    if (!first) throw new Error("no finding");
    const plain = { ...first, rules: [], evidence: null };
    expect(ruleBehind({ ...plain, code: "default_allow" })).toBeNull();
    expect(ruleBehind({ ...plain, code: "no_invariants" })).toBeUndefined();
    const evidence = first.evidence && { ...first.evidence, decidedBy: null };
    expect(ruleBehind({ ...plain, evidence })).toBeNull();
  });

  it("folds long stretches without findings and loses no rule", () => {
    const [quiet] = annotated.rules.filter((r) => r.rule.id === "allow-dmz-to-db");
    const [loud] = annotated.rules;
    if (!quiet || !loud) throw new Error("no rules");
    const runs = foldQuiet([quiet, quiet, loud, quiet, quiet, quiet, quiet]);
    expect(runs.map((r) => (r.kind === "quiet" ? r.rules.length : r.rule.position))).toEqual([
      7, 7, 1, 4,
    ]);
  });
});

it("writes rule numbers as text", () => {
  expect(ruleNumbers([1])).toBe("rule 1");
  expect(ruleNumbers([1, 3])).toBe("rules 1 and 3");
  expect(ruleNumbers([1, 3, 4])).toBe("rules 1, 3 and 4");
  expect(ruleNumbers([1, 3, 4, 5])).toBe("rules 1, 3, 4 and others");
});

describe("locating values in the document", () => {
  const text = sampleText("misconfigured");
  const state = EditorState.create({ doc: text, extensions: [language] });
  const at = (pointer: string) => {
    const range = locatePointer(state, pointer);
    return range && text.slice(range.from, range.to);
  };

  it("follows JSON Pointers", () => {
    expect(at("/name")).toBe('"Misconfigured edge firewall"');
    expect(at("/rules/1/id")).toBe('"block-dmz-ssh"');
    expect(at("/rules/5/destinationPorts/1")).toBe("443");
    expect(at("")).toBe(text.trimEnd());
  });

  it("falls back to the closest ancestor", () => {
    expect(at("/rules/1/id/nothing")).toBe('"block-dmz-ssh"');
    expect(JSON.parse(at("/rules/1/missing") ?? "")).toMatchObject({ id: "block-dmz-ssh" });
  });

  it("finds every rule of the report", () => {
    for (const rule of report.rules) {
      const range = locateById(state, "rules", rule.id);
      expect(range && JSON.parse(text.slice(range.from, range.to))).toMatchObject({ id: rule.id });
    }
    expect(locateById(state, "rules", "nope")).toBeNull();
  });

  it("survives broken documents", () => {
    const broken = EditorState.create({ doc: '{"rules": [{"id": ', extensions: [language] });
    expect(() => locatePointer(broken, "/rules/0/id")).not.toThrow();
    expect(locatePointer(EditorState.create({ doc: "", extensions: [language] }), "/a")).toEqual({
      from: 0,
      to: 0,
    });
  });
});

it("describes packets with and without ports", () => {
  const packet = {
    protocol: "tcp",
    source: "1.1.1.1",
    sourcePort: 5,
    destination: "2.2.2.2",
    destinationPort: 80,
  };
  expect(describePacket(packet)).toBe("tcp from 1.1.1.1:5 to 2.2.2.2:80");
  expect(
    describePacket({ ...packet, protocol: "icmp", sourcePort: null, destinationPort: null }),
  ).toBe("icmp from 1.1.1.1 to 2.2.2.2");
  expect(
    describePacket({ ...packet, source: "2001:db8::1", destination: "::1", sourcePort: null }),
  ).toBe("tcp from 2001:db8::1 to [::1]:80");
});

it("exports plain text with evidence and the incomplete-analysis status", () => {
  const text = reportText({ ...report, complete: false, inconclusive: ["budget exhausted"] });
  expect(text).toContain("Analysis: incomplete");
  expect(text).toContain("budget exhausted");
  expect(text).toContain("Evidence:");
  expect(text).toContain("deny-vpn");
});
