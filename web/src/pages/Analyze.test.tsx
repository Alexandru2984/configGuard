import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { type ComponentProps, useImperativeHandle, useRef } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import misconfigured from "../../../fixtures/expected/misconfigured.json";
import type Editor from "../components/Editor";
import Analyze from "./Analyze";

const revealed: unknown[] = [];
let marked: string[] = [];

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
      revealPosition: (line: number, column: number) => revealed.push([line, column]),
      revealRule: (id: string) => revealed.push(id),
      markUnused: (ids: string[]) => {
        marked = ids;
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
  limits: { documentBytes: 262144, rules: 1, zones: 1, invariants: 1, queries: 1, work: 1 },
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
