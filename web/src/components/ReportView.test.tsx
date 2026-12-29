import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import misconfigured from "../../../fixtures/expected/misconfigured.json";
import threeTier from "../../../fixtures/expected/three-tier.json";
import imported from "../../../fixtures/iptables/expected/server-report.json";
import docker from "../../../fixtures/nftables/expected/docker-report.json";
import type { Report } from "../api/types";
import { ReportView } from "./ReportView";

const bad = misconfigured as unknown as Report;
const good = threeTier as unknown as Report;

const details = (title: string | RegExp) => {
  const found = screen.getByText(title, { selector: "summary *" }).closest("details");
  if (!found) throw new Error("not in a finding");
  return found;
};

describe("ReportView", () => {
  it("filters findings by severity without changing the report verdict", async () => {
    render(<ReportView report={bad} />);
    await userEvent.selectOptions(screen.getByRole("combobox", { name: "Severity" }), "critical");
    expect(screen.getByText("2 of 2 invariants are violated")).toBeVisible();
    expect(screen.getByText(/Showing 1 of 9 findings/)).toBeVisible();
    expect(screen.getByText("Invariant 'no-public-ssh' is violated")).toBeVisible();
    expect(screen.queryByText(/Rule 'deny-vpn' contradicts/)).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(screen.getByText(/Rule 'deny-vpn' contradicts/)).toBeVisible();
  });

  it("starts with a verdict", () => {
    render(<ReportView report={bad} />);
    expect(screen.getByText("2 of 2 invariants are violated")).toBeVisible();
    expect(screen.getByText("4 of 8 rules are never used")).toBeVisible();
    expect(screen.getByText("2 possible risks")).toBeVisible();
  });

  it("has a verdict when rules are used but change nothing", () => {
    render(<ReportView report={docker as unknown as Report} />);
    expect(
      screen.getByText("Every rule for this traffic is used, but 2 of 3 change nothing"),
    ).toBeVisible();
  });

  it("names the family that the policy is about", () => {
    const scope = /are about IPv4 only/;
    const { rerender } = render(<ReportView report={good} />);
    expect(screen.getByText(scope)).toBeVisible();
    rerender(<ReportView report={{ ...good, families: ["ipv4", "ipv6"] }} />);
    expect(screen.queryByText(scope)).not.toBeInTheDocument();
    // Reports that were saved by version 0.3.0 have no families, and are about IPv4.
    const { families: _, ...old } = good;
    rerender(<ReportView report={old as Report} />);
    expect(screen.getByText(scope)).toBeVisible();
  });

  it("attaches findings to the rules that cause them", () => {
    render(<ReportView report={bad} />);
    const list = screen.getByRole("list", { name: "Rules in evaluation order" });
    const entries = Array.from(list.children).map((li) => ({
      text: li.querySelector(".step")?.textContent,
      findings: li.querySelectorAll(".finding").length,
    }));
    expect(entries).toEqual([
      { text: "1allow-dmz-tcpallow", findings: 4 },
      {
        text: "2block-dmz-sshnever used, covered by rule 1Intended to keep SSH closeddeny",
        findings: 0,
      },
      { text: "3allow-vpnallow", findings: 4 },
      { text: "4allow-vpn-againnever used, covered by rule 3allow", findings: 0 },
      { text: "5deny-vpnnever used, covered by rule 3deny", findings: 0 },
      { text: "6allow-dmz-webnever used, covered by rule 1allow", findings: 0 },
      { text: "7allow-dmz-to-dballow", findings: 0 },
      { text: "8deny-allchanges nothingdeny", findings: 1 },
      { text: "everything elsedeny", findings: 0 },
    ]);
  });

  it("can group findings by category and severity", async () => {
    render(<ReportView report={bad} />);
    const headings = () => screen.getAllByRole("heading", { level: 4 }).map((h) => h.textContent);
    await userEvent.click(screen.getByRole("radio", { name: "Category" }));
    expect(headings()).toEqual([
      "Violated invariants 2",
      "Rules that never take effect 4",
      "Possible risks 2",
      "Observations 1",
    ]);
    await userEvent.click(screen.getByRole("radio", { name: "Severity" }));
    expect(headings()).toEqual(["Critical 1", "High 4", "Medium 1", "Low 2", "Info 1"]);
  });

  it("opens the most severe finding and shows how its evidence is decided", async () => {
    render(<ReportView report={bad} />);
    expect(details("Invariant 'no-public-ssh' is violated").open).toBe(true);
    const other = details("Invariant 'internal-isolated' is violated");
    expect(other.open).toBe(false);
    const rows = within(other)
      .getAllByRole("listitem", { hidden: true })
      .map((r) => r.textContent);
    expect(rows).toEqual([
      "1allow-dmz-tcpno match",
      "2block-dmz-sshno match",
      "3allow-vpnallow",
      "5 later rules are not looked at",
    ]);
  });

  it("leads from the list to the rule in the editor", async () => {
    const onRule = vi.fn();
    render(<ReportView report={bad} onRule={onRule} />);
    const [button] = screen.getAllByRole("button", { name: "Show rule deny-vpn in the editor" });
    if (button) await userEvent.click(button);
    expect(onRule).toHaveBeenCalledWith("deny-vpn");
  });

  it("shows many queries by answer and marks conditional rules", () => {
    render(<ReportView report={imported as unknown as Report} />);
    const lines = ["allowed", "partly"].map((word) =>
      screen.getByText(word, { selector: "summary span" }),
    );
    expect(lines[0]?.nextSibling).toHaveTextContent(/^telnet, msrpc, .*, mongodb$/);
    expect(lines[1]?.nextSibling).toHaveTextContent(/^ssh$/);
    expect(screen.queryByText("denied", { selector: "summary span" })).not.toBeInTheDocument();
    expect(screen.getAllByText("may not apply")).toHaveLength(2);
  });

  it("does not present the absence of findings as a guarantee", () => {
    render(<ReportView report={good} />);
    expect(screen.getByText(`All ${good.invariants.length} invariants hold`)).toBeVisible();
    expect(screen.getByText("Every rule is used")).toBeVisible();
    expect(
      screen.getByText(/It says nothing about how your firewall was configured/),
    ).toBeVisible();
  });

  it("folds rules without findings", () => {
    render(<ReportView report={good} />);
    const quiet = screen
      .getByText(`${good.rules.length} rules without findings`)
      .closest("details");
    expect(quiet?.querySelectorAll(".step-used")).toHaveLength(good.rules.length);
  });

  it("does not claim anything about checks without an answer", () => {
    const invariants = good.invariants.map((i, n) =>
      n === 0 ? { ...i, status: "inconclusive" as const } : i,
    );
    render(
      <ReportView
        report={{ ...good, complete: false, inconclusive: ["invariant 'x'"], invariants }}
      />,
    );
    expect(screen.getByRole("status")).toHaveTextContent("This analysis is incomplete.");
    expect(screen.getByText("1 invariant without an answer")).toBeVisible();
    expect(screen.queryByText(/invariants hold/)).not.toBeInTheDocument();
  });

  it("says when there is nothing to compare with", () => {
    render(<ReportView report={{ ...good, invariants: [] }} />);
    expect(screen.getByText(/nothing was compared with what you intend/)).toBeVisible();
  });

  it("renders text from the policy as text", () => {
    const html = '<img src=x onerror="alert(1)">';
    const [first] = bad.findings;
    if (!first) throw new Error("no finding");
    const { container } = render(
      <ReportView report={{ ...bad, findings: [{ ...first, title: html, explanation: html }] }} />,
    );
    expect(container.querySelector("img")).toBeNull();
    expect(screen.getAllByText(html)).toHaveLength(2);
  });
});
