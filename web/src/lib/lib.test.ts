import { EditorState } from "@codemirror/state";
import { describe, expect, it } from "vitest";
import misconfigured from "../../../fixtures/expected/misconfigured.json";
import type { Evidence, Report, RuleResult } from "../api/types";
import { describePacket } from "./labels";
import { language, locateById, locatePointer } from "./locate";
import { sampleText } from "./samples";
import { traceOf } from "./trace";

const report = misconfigured as unknown as Report;

describe("traceOf", () => {
  const rules: RuleResult[] = ["a", "b", "c", "d", "e", "f"].map((id) => ({
    id,
    description: "",
    action: "allow",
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
    expect(trace).toMatchObject({ hidden: 1, unreached: 1, decision: { position: 5, id: "e" } });
  });

  it("goes through every rule when the default action decides", () => {
    expect(traceOf(evidence(null), rules, 2)).toMatchObject({
      hidden: 4,
      unreached: 0,
      decision: null,
    });
  });

  it("has nothing to skip when the first rule decides", () => {
    expect(traceOf(evidence("a"), rules)).toMatchObject({ skipped: [], hidden: 0, unreached: 5 });
  });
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
});
