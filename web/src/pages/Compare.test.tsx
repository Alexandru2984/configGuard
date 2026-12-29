import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { type ComponentProps, useImperativeHandle, useRef } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import groups from "../../../fixtures/aws/expected/web-admin.json";
import reordered from "../../../fixtures/comparisons/expected/reordered.json";
import server from "../../../fixtures/comparisons/expected/server.json";
import imported from "../../../fixtures/iptables/expected/server.json";
import tables from "../../../fixtures/nftables/expected/server.json";
import type { Comparison, Issue } from "../api/types";
import { ComparisonView } from "../components/ComparisonView";
import type Editor from "../components/Editor";
import Compare from "./Compare";

const revealed: unknown[] = [];

// CodeMirror needs layout, which jsdom lacks. The real editor is covered by the browser tests.
vi.mock("../components/Editor", () => ({
  default: function FakeEditor({
    ref,
    label,
    initialText,
    onChange,
  }: ComponentProps<typeof Editor>) {
    const area = useRef<HTMLTextAreaElement>(null);
    useImperativeHandle(ref, () => ({
      getText: () => area.current?.value ?? "",
      setText: (text: string) => {
        if (area.current) area.current.value = text;
      },
      revealPointer: (pointer: string) => revealed.push([label, pointer]),
      revealPosition: (line: number) => revealed.push([label, line]),
      revealRule: (id: string) => revealed.push([label, id]),
      markUnused: () => {},
      markLines: () => {},
    }));
    return (
      <textarea
        ref={area}
        aria-label={label}
        defaultValue={initialText}
        onChange={(e) => onChange(e.target.value)}
      />
    );
  },
}));

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status });
const complete = { ...server, work: { used: 1, limit: 2 } };

/** Answers by path, and records what was sent. */
function api(answers: Record<string, (body: string) => Response>) {
  const calls: { path: string; body: string }[] = [];
  vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
    const path = url.replace("/api/v1", "");
    if (path === "/version") return json(500, {});
    const body = String(init.body);
    calls.push({ path, body });
    const answer = answers[path];
    if (!answer) throw new Error(`unexpected request: ${path}`);
    return answer(body);
  });
  return calls;
}

const start = () => userEvent.click(screen.getByRole("button", { name: "Compare versions" }));
const type = (label: string, value: string) =>
  fireEvent.change(screen.getByRole("textbox", { name: label }), { target: { value } });

beforeEach(() => {
  revealed.length = 0;
});

describe("Compare", () => {
  it("compares iptables rules under the same choice of chain and interface", async () => {
    const calls = api({
      // Like the server, which repeats the choices that it was given.
      "/imports/iptables": (body) => {
        const { text: _, ...selection } = JSON.parse(body);
        return json(200, { ...imported, ...selection });
      },
      "/comparisons": () => json(200, complete),
    });
    render(<Compare />);
    await start();
    expect(await screen.findByText("1 newly allowed, 1 newly denied")).toBeVisible();
    const imports = calls.filter((c) => c.path === "/imports/iptables").map((c) => c.body);
    expect(JSON.parse(imports[0] ?? "")).not.toHaveProperty("chain");
    // The new version is read first, and the current one with the same choices.
    expect(JSON.parse(imports[1] ?? "")).toMatchObject({ chain: "INPUT", inInterface: "" });
    expect(JSON.parse(calls.at(-1)?.body ?? "")).toEqual({
      before: imported.policy,
      after: imported.policy,
    });

    await userEvent.click(
      screen.getByRole("button", { name: "Show rule INPUT-11 in the current version" }),
    );
    expect(revealed).toEqual([["Current version", 25]]);

    await userEvent.selectOptions(screen.getByLabelText("arriving on"), "wg0");
    await waitFor(() => expect(calls).toHaveLength(6));
    for (const call of calls.slice(3, 5))
      expect(JSON.parse(call.body)).toMatchObject({ chain: "INPUT", inInterface: "wg0" });
  });

  it("compares the same security groups on both sides", async () => {
    const calls = api({
      "/imports/aws-security-groups": () => json(200, groups),
      "/comparisons": () => json(200, complete),
    });
    render(<Compare />);
    type("Current version", '{"SecurityGroups": []}');
    type("New version", '{"SecurityGroups": []}');
    await start();
    expect(await screen.findByText("1 newly allowed, 1 newly denied")).toBeVisible();
    expect(JSON.parse(calls[0]?.body ?? "")).not.toHaveProperty("groups");
    expect(JSON.parse(calls[1]?.body ?? "")).toMatchObject({
      chain: "inbound",
      groups: groups.groups,
    });
    await userEvent.click(screen.getByRole("button", { name: "Remove group admin" }));
    await waitFor(() => expect(calls).toHaveLength(6));
    expect(JSON.parse(calls[3]?.body ?? "")).toMatchObject({ groups: groups.groups.slice(0, 1) });
  });

  it("compares iptables with nftables rules", async () => {
    const calls = api({
      "/imports/iptables": () => json(200, imported),
      "/imports/nftables": () => json(200, tables),
      "/comparisons": () => json(200, complete),
    });
    render(<Compare />);
    type("New version", "table inet filter {\n}\n");
    await start();
    expect(await screen.findByText("1 newly allowed, 1 newly denied")).toBeVisible();
    // The hook of nftables, which is read first, is a chain of iptables.
    expect(calls.map((c) => c.path)).toEqual([
      "/imports/nftables",
      "/imports/iptables",
      "/comparisons",
    ]);
    expect(JSON.parse(calls[1]?.body ?? "")).toMatchObject({ chain: "INPUT" });
    const choice = screen.getByLabelText("New connections at hook");
    expect([...choice.querySelectorAll("option")].map((o) => o.textContent)).toEqual([
      "input",
      "forward",
      "output",
    ]);
  });

  it("shows problems next to the version that has them", async () => {
    const issue: Issue = {
      kind: "schema",
      code: "missing_field",
      message: "The field 'rules' is required.",
      path: "/rules",
      line: null,
      column: null,
    };
    const calls = api({
      "/policies/validate": (body) =>
        json(200, body === "{}" ? { valid: false, issues: [issue] } : { valid: true, issues: [] }),
    });
    render(<Compare />);
    type("Current version", "{}");
    type("New version", '{"a": 1}');
    await start();
    await userEvent.click(await screen.findByRole("button", { name: /'rules' is required/ }));
    expect(revealed).toEqual([["Current version", "/rules"]]);
    expect(calls.some((c) => c.path === "/comparisons")).toBe(false);

    type("New version", " ");
    await start();
    expect(await screen.findByText(/There is nothing to analyze/)).toBeVisible();
  });

  it("compares a snapshot of both versions even if one is edited while reading the other", async () => {
    let release: (() => void) | undefined;
    const waiting = new Promise<void>((resolve) => {
      release = resolve;
    });
    const calls: string[] = [];
    vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
      if (url.endsWith("/version")) return json(500, {});
      calls.push(String(init.body));
      if (calls.length === 1) await waiting;
      if (url.endsWith("/comparisons")) return json(200, complete);
      return json(200, { valid: true, issues: [] });
    });
    render(<Compare />);
    type("Current version", '{"name":"original"}');
    type("New version", '{"name":"candidate"}');
    await start();
    await waitFor(() => expect(calls).toHaveLength(1));
    type("Current version", '{"name":"edited"}');
    release?.();
    expect(await screen.findByText(/has changed since this comparison/)).toBeVisible();
    expect(JSON.parse(calls.at(-1) ?? "{}")).toMatchObject({
      before: { name: "original" },
      after: { name: "candidate" },
    });
  });

  it("says when a version changed after the comparison", async () => {
    api({
      "/policies/validate": () => json(200, { valid: true, issues: [] }),
      "/comparisons": () => json(200, { ...reordered, work: complete.work }),
    });
    render(<Compare />);
    type("Current version", "{}");
    type("New version", "{}");
    await start();
    expect(await screen.findByText("Both versions decide every IPv4 packet alike")).toBeVisible();
    expect(screen.queryByLabelText("New connections in chain")).not.toBeInTheDocument();
    type("New version", "{ }");
    expect(screen.getByText(/has changed since this comparison/)).toBeVisible();
  });
});

describe("ComparisonView", () => {
  const view = (changes: Partial<Comparison>) =>
    render(
      <ComparisonView comparison={{ ...(complete as Comparison), ...changes }} onRule={() => {}} />,
    );

  it("never presents an incomplete comparison as equal", () => {
    view({ complete: false, changes: [] });
    expect(screen.queryByText(/alike/)).not.toBeInTheDocument();
    expect(screen.getByText("The versions may still differ.", { exact: false })).toBeVisible();
  });

  it("does not name a family when both are compared", () => {
    view({ changes: [], families: ["ipv4", "ipv6"] });
    expect(screen.getByText(/^Both versions decide every packet alike/)).toBeVisible();
  });

  it("marks changes that depend on conditional rules", () => {
    const [first, second] = (complete as Comparison).changes;
    if (!first || !second) throw new Error("The sample has two changes.");
    view({ changes: [{ ...first, certain: false }, second] });
    expect(screen.getAllByText(/Only possible/)).toHaveLength(1);
  });

  it("names the default action", () => {
    const [first] = (complete as Comparison).changes;
    if (!first) throw new Error("The sample has changes.");
    view({ changes: [{ ...first, before: { ...first.before, decidedBy: null } }] });
    expect(screen.getByText("default action")).toBeVisible();
    expect(screen.getByText("1 newly allowed, 0 newly denied")).toBeVisible();
  });
});
