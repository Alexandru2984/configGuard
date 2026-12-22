import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { type ComponentProps, useImperativeHandle, useRef } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import groups from "../../../fixtures/aws/expected/web.json";
import groupsReport from "../../../fixtures/aws/expected/web-report.json";
import misconfigured from "../../../fixtures/expected/misconfigured.json";
import imported from "../../../fixtures/iptables/expected/server.json";
import importedReport from "../../../fixtures/iptables/expected/server-report.json";
import tables from "../../../fixtures/nftables/expected/server.json";
import tablesReport from "../../../fixtures/nftables/expected/server-report.json";
import type Editor from "../components/Editor";
import type { LineNote } from "../lib/rules";
import Analyze from "./Analyze";

const revealed: unknown[] = [];
let marked: string[] = [];
let notes: Record<number, string> = {};

// CodeMirror needs layout, which jsdom lacks. The real editor is covered by the browser tests.
vi.mock("../components/Editor", () => ({
  default: function FakeEditor({ ref, initialText, onChange }: ComponentProps<typeof Editor>) {
    const area = useRef<HTMLTextAreaElement>(null);
    useImperativeHandle(ref, () => ({
      getText: () => area.current?.value ?? "",
      setText: (text: string) => {
        if (area.current) area.current.value = text;
      },
      revealPointer: (pointer: string) => revealed.push(pointer),
      revealPosition: (line: number, column: number | null) => revealed.push([line, column]),
      revealRule: (id: string) => revealed.push(id),
      markUnused: (ids: string[]) => {
        marked = ids;
      },
      markLines: (lines: LineNote[]) => {
        notes = Object.fromEntries(lines.map(({ line, text }) => [line, text]));
      },
    }));
    return (
      <textarea
        ref={area}
        aria-label="Policy document"
        defaultValue={initialText}
        onChange={(e) => onChange(e.target.value)}
      />
    );
  },
}));

const version = {
  engineVersion: "0.1.0",
  schemaVersion: 1,
  lean: "4",
  limits: {
    documentBytes: 262144,
    comparisonBytes: 524288,
    rules: 1,
    zones: 1,
    invariants: 1,
    queries: 1,
    work: 1,
  },
  storage: { enabled: true, retentionHours: 24 },
};

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status });

/** Answers `/version`, and leaves other requests to the test. */
function server(answer: (url: string, init: RequestInit) => Promise<Response>) {
  const calls = vi.fn(answer);
  vi.stubGlobal("fetch", (url: string, init: RequestInit) =>
    url.endsWith("/version") ? Promise.resolve(json(200, version)) : calls(url, init),
  );
  return calls;
}

const start = () => userEvent.click(screen.getByRole("button", { name: "Analyze policy" }));

beforeEach(() => {
  revealed.length = 0;
});

describe("the analysis workspace", () => {
  it("sends the text unchanged and shows the report", async () => {
    const calls = server(async () =>
      json(200, { id: null, createdAt: null, expiresAt: null, report: misconfigured }),
    );
    render(<Analyze />);
    await start();
    expect(await screen.findByText("Invariant 'no-public-ssh' is violated")).toBeVisible();
    const [url, init] = calls.mock.calls[0] ?? [];
    expect(url).toBe("/api/v1/analyses");
    const area = screen.getByRole<HTMLTextAreaElement>("textbox", { name: "Policy document" });
    expect(init?.body).toBe(area.value);
    expect(marked).toEqual(["block-dmz-ssh", "allow-vpn-again", "deny-vpn", "allow-dmz-web"]);
    expect(screen.queryByText("Open saved report")).not.toBeInTheDocument();
    await userEvent.type(area, " ");
    expect(screen.getByText("The policy has changed since this analysis.")).toBeVisible();
  });

  it("saves only when asked, and keeps the identifier out of the path", async () => {
    const id = "0123456789abcdef0123456789abcdef";
    const calls = server(async () =>
      json(201, {
        id,
        createdAt: "2026-01-01T00:00:00Z",
        expiresAt: "2026-01-02T00:00:00Z",
        report: misconfigured,
      }),
    );
    render(<Analyze />);
    await userEvent.click(
      await screen.findByRole("checkbox", { name: /Save the report for 24 hours/ }),
    );
    await start();
    expect(await screen.findByRole("link", { name: "Open saved report" })).toHaveAttribute(
      "href",
      `/report#${id}`,
    );
    expect(calls.mock.calls[0]?.[0]).toBe("/api/v1/analyses?store=true");
  });

  it("lists problems and leads to them", async () => {
    const issue = { kind: "semantic", message: "Bad.", line: null, column: null };
    server(async () =>
      json(422, {
        error: {
          code: "invalid_policy",
          message: "The document is not a valid policy.",
          requestId: "abc",
          issues: [
            { ...issue, code: "unknown_zone", path: "/rules/0/source" },
            { ...issue, code: "x", path: "", line: 3, column: 4 },
          ],
        },
      }),
    );
    render(<Analyze />);
    await start();
    expect(await screen.findByRole("alert")).toHaveTextContent("2 problems to fix");
    await userEvent.click(screen.getByRole("button", { name: /\/rules\/0\/source/ }));
    await userEvent.click(screen.getByRole("button", { name: /line 3, column 4/ }));
    expect(revealed).toEqual(["/rules/0/source", [3, 4]]);
  });

  describe("with nftables rules", () => {
    const rules = "table inet filter {\n}\n";
    const analysis = { id: null, createdAt: null, expiresAt: null, report: tablesReport };

    async function analyzeRules(imported: object) {
      const calls = server((url) =>
        Promise.resolve(json(200, url.includes("/imports/") ? imported : analysis)),
      );
      render(<Analyze />);
      fireEvent.change(screen.getByRole("textbox", { name: "Policy document" }), {
        target: { value: rules },
      });
      await start();
      await screen.findByRole("button", { name: "Download report" });
      return calls;
    }

    it("imports them for one hook and explains the lines", async () => {
      const calls = await analyzeRules(tables);
      expect(calls.mock.calls.map(([url]) => url)).toEqual([
        "/api/v1/imports/nftables",
        "/api/v1/analyses",
      ]);
      expect(notes).toMatchObject({
        16: "not about new connections",
        17: "other interface",
        19: "other address family",
        22: "never used here",
      });
      expect(screen.queryByLabelText("leaving on")).not.toBeInTheDocument();
      await userEvent.selectOptions(screen.getByLabelText("New connections at hook"), "forward");
      await waitFor(() => expect(calls).toHaveBeenCalledTimes(4));
      expect(JSON.parse(String(calls.mock.calls[2]?.[1].body))).toEqual({
        text: rules,
        family: "ipv4",
        chain: "forward",
      });
    });

    it("says that the other family is not filtered", async () => {
      await analyzeRules({ ...tables, families: ["ipv4"] });
      expect(screen.getByText(/nftables lets all IPv6 connections through/)).toBeVisible();
    });
  });

  describe("with AWS security groups", () => {
    const text = '{"SecurityGroups": []}';
    const [web, database, admin] = groups.availableGroups.map((g) => g.id);
    const analysis = { id: null, createdAt: null, expiresAt: null, report: groupsReport };
    const optionsOf = (label: string) =>
      [...screen.getByLabelText(label).querySelectorAll("option")].map((o) => o.textContent);

    async function analyzeGroups() {
      const calls = server((url, init) => {
        if (!url.includes("/imports/")) return Promise.resolve(json(200, analysis));
        // Like the server, which repeats the choices that it was given.
        const { text: _, ...selection } = JSON.parse(String(init.body));
        return Promise.resolve(json(200, { ...groups, ...selection }));
      });
      render(<Analyze />);
      fireEvent.change(screen.getByRole("textbox", { name: "Policy document" }), {
        target: { value: text },
      });
      await start();
      await screen.findByRole("button", { name: "Download report" });
      const selections = () =>
        calls.mock.calls
          .filter(([url]) => url.includes("/imports/"))
          .map(([, init]) => JSON.parse(String(init.body)));
      return { calls, selections };
    }

    it("imports them and explains the lines", async () => {
      const { calls } = await analyzeGroups();
      expect(calls.mock.calls[0]?.[0]).toBe("/api/v1/imports/aws-security-groups");
      expect(notes).toEqual({ 57: "other address family", 70: "covered by other rules" });
      expect(screen.queryByLabelText("arriving on")).not.toBeInTheDocument();
    });

    it("adds and removes groups of the resource", async () => {
      const { selections } = await analyzeGroups();
      const base = { text, family: "ipv4", chain: "inbound" };
      expect(optionsOf("and")).toEqual(["no other group", "database", "admin", "load-balancer"]);
      await userEvent.selectOptions(screen.getByLabelText("and"), "admin");
      await waitFor(() => expect(selections()).toHaveLength(2));
      expect(selections()[1]).toEqual({ ...base, groups: [web, admin] });
      const remove = await screen.findByRole("button", { name: "Remove group admin" });
      expect(optionsOf("of a resource with group")).toEqual(["web", "database", "load-balancer"]);
      await userEvent.selectOptions(screen.getByLabelText("of a resource with group"), "database");
      await waitFor(() => expect(selections()).toHaveLength(3));
      expect(selections()[2]).toEqual({ ...base, groups: [database, admin] });
      await userEvent.click(remove);
      await waitFor(() => expect(selections()).toHaveLength(4));
      expect(selections()[3]).toEqual({ ...base, groups: [database] });
      await userEvent.selectOptions(screen.getByLabelText("New connections"), "outbound");
      await waitFor(() => expect(selections()).toHaveLength(5));
      expect(selections()[4]).toEqual({ ...base, chain: "outbound", groups: [database] });
      await userEvent.selectOptions(screen.getByLabelText("Rules for"), "IPv6");
      await waitFor(() => expect(selections()).toHaveLength(6));
      expect(selections()[5]).toMatchObject({
        family: "ipv6",
        chain: "outbound",
        groups: [database],
      });
    });
  });

  describe("with iptables rules", () => {
    const rules = "*filter\n:INPUT DROP [0:0]\nCOMMIT\n";
    const analysis = { id: null, createdAt: null, expiresAt: null, report: importedReport };
    const editor = () => screen.getByRole("textbox", { name: "Policy document" });
    const answer = (url: string) =>
      Promise.resolve(json(200, url.includes("/imports/") ? imported : analysis));

    async function analyzeRules() {
      const calls = server(answer);
      render(<Analyze />);
      fireEvent.change(editor(), { target: { value: rules } });
      await start();
      await screen.findByRole("button", { name: "Download report" });
      return calls;
    }

    it("imports them, analyzes the policy and explains the lines", async () => {
      const calls = await analyzeRules();
      expect(calls.mock.calls.map(([url]) => url)).toEqual([
        "/api/v1/imports/iptables",
        "/api/v1/analyses",
      ]);
      expect(JSON.parse(String(calls.mock.calls[0]?.[1].body))).toEqual({ text: rules });
      expect(JSON.parse(String(calls.mock.calls[1]?.[1].body))).toEqual(imported.policy);
      expect(screen.getByText(/New IPv4 connections to this host/)).toBeVisible();
      expect(notes).toMatchObject({
        15: "other interface",
        16: "not about new connections",
        22: "never used here",
        24: "does not decide",
      });
      const [button] = screen.getAllByRole("button", { name: "Show rule INPUT-8 in the editor" });
      if (button) await userEvent.click(button);
      expect(revealed).toEqual([[22, null]]);
    });

    it("analyzes another chain or interface on request", async () => {
      const calls = await analyzeRules();
      await userEvent.selectOptions(screen.getByLabelText("arriving on"), "wg0");
      await waitFor(() => expect(calls).toHaveBeenCalledTimes(4));
      expect(JSON.parse(String(calls.mock.calls[2]?.[1].body))).toEqual({
        text: rules,
        family: "ipv4",
        chain: "INPUT",
        inInterface: "wg0",
        outInterface: "",
      });
      await userEvent.selectOptions(screen.getByLabelText("New connections in chain"), "FORWARD");
      await waitFor(() => expect(calls).toHaveBeenCalledTimes(6));
      expect(JSON.parse(String(calls.mock.calls[4]?.[1].body))).toEqual({
        text: rules,
        family: "ipv4",
        chain: "FORWARD",
      });
    });

    it("lets one choose the address family when the text has both", async () => {
      const both = { ...imported, families: ["ipv4", "ipv6"] };
      const calls = server((url) =>
        Promise.resolve(json(200, url.includes("/imports/") ? both : analysis)),
      );
      render(<Analyze />);
      fireEvent.change(editor(), { target: { value: rules } });
      await start();
      await userEvent.selectOptions(await screen.findByLabelText("Rules for"), "IPv6");
      await waitFor(() => expect(calls).toHaveBeenCalledTimes(4));
      expect(JSON.parse(String(calls.mock.calls[2]?.[1].body))).toEqual({
        text: rules,
        family: "ipv6",
      });
      expect(screen.queryByText(/has rules of its own/)).not.toBeInTheDocument();
    });

    it("says that the rules of the other family are missing", async () => {
      await analyzeRules();
      expect(screen.queryByLabelText("Rules for")).not.toBeInTheDocument();
      expect(screen.getByText(/IPv6 has rules of its own/)).toHaveTextContent("ip6tables-save");
    });

    it("continues with the policy", async () => {
      await analyzeRules();
      await userEvent.click(screen.getByRole("button", { name: "Edit as policy" }));
      expect(JSON.parse((editor() as HTMLTextAreaElement).value)).toEqual(imported.policy);
      expect(screen.queryByLabelText("New connections in chain")).not.toBeInTheDocument();
    });

    it("leads to lines that cannot be imported", async () => {
      const issue = { kind: "semantic", code: "invalid_rule", path: "", column: null };
      server(async () =>
        json(422, {
          error: {
            code: "invalid_rules",
            message: "The rules cannot be imported.",
            requestId: "abc",
            issues: [{ ...issue, message: "Unknown protocol 'x'.", line: 7 }],
          },
        }),
      );
      render(<Analyze />);
      fireEvent.change(editor(), { target: { value: rules } });
      await start();
      await userEvent.click(
        await screen.findByRole("button", { name: /Unknown protocol.*line 7$/ }),
      );
      expect(revealed).toEqual([[7, null]]);
    });
  });

  it("does not send an empty document", async () => {
    const calls = server(async () => json(200, {}));
    render(<Analyze />);
    fireEvent.change(screen.getByRole("textbox"), { target: { value: " \n" } });
    await start();
    expect(await screen.findByRole("alert")).toHaveTextContent("There is nothing to analyze.");
    expect(calls).not.toHaveBeenCalled();
  });

  it("can be cancelled", async () => {
    let signal: AbortSignal | null | undefined;
    server((_, init) => {
      signal = init.signal;
      return new Promise((_, reject) => {
        signal?.addEventListener("abort", () => reject(signal?.reason));
      });
    });
    render(<Analyze />);
    await start();
    expect(await screen.findByText(/Analyzing…/)).toBeVisible();
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(signal?.aborted).toBe(true);
    expect(await screen.findByText(/Cancelled/)).toBeVisible();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it.each([
    ["a network failure", () => Promise.reject(new TypeError("x")), /cannot be reached/],
    ["a proxy error page", async () => new Response("<html>", { status: 502 }), /\(502\)/],
    [
      "a full queue",
      async () =>
        json(503, {
          error: { code: "busy", message: "Too many analyses are running.", requestId: "r" },
        }),
      /Too many analyses/,
    ],
  ])("explains %s", async (_, answer, text) => {
    server(answer);
    render(<Analyze />);
    await start();
    expect(await screen.findByRole("alert")).toHaveTextContent(text);
    expect(screen.getByRole("button", { name: "Analyze policy" })).toBeEnabled();
  });

  it("opens files, but not large or binary ones", async () => {
    const calls = server(async () => json(200, {}));
    render(<Analyze />);
    const input = screen.getByLabelText<HTMLInputElement>("Policy file");
    const area = screen.getByRole<HTMLTextAreaElement>("textbox", { name: "Policy document" });
    await userEvent.upload(input, new File(['{"a": 1}'], "a.json", { type: "application/json" }));
    await waitFor(() => expect(area.value).toBe('{"a": 1}'));
    await userEvent.upload(
      input,
      new File([new Uint8Array([0xff, 0xfe])], "b.json", { type: "application/json" }),
    );
    expect(await screen.findByRole("alert")).toHaveTextContent("b.json is not a UTF-8 text file.");
    await userEvent.upload(
      input,
      new File(["x".repeat(262145)], "c.json", { type: "application/json" }),
    );
    expect(await screen.findByText("c.json is larger than 256 KiB.")).toBeVisible();
    expect(area.value).toBe('{"a": 1}');
    expect(calls).not.toHaveBeenCalled();
  });
});
