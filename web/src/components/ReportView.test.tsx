import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import misconfigured from "../../../fixtures/expected/misconfigured.json";
import threeTier from "../../../fixtures/expected/three-tier.json";
import type { Report } from "../api/types";
import { ReportView } from "./ReportView";

const bad = misconfigured as unknown as Report;
const good = threeTier as unknown as Report;

describe("ReportView", () => {
  it("groups findings by category and by severity", async () => {
    render(<ReportView report={bad} />);
    const headings = () => screen.getAllByRole("heading", { level: 3 }).map((h) => h.textContent);
    expect(headings()).toEqual([
      "Violated invariants 2",
      "Rules that never take effect 4",
      "Possible risks 2",
      "Observations 1",
    ]);
    await userEvent.click(screen.getByRole("radio", { name: "Severity" }));
    expect(headings()).toEqual(["Critical 1", "High 4", "Medium 1", "Low 2", "Info 1"]);
    expect(screen.getAllByRole("article")).toHaveLength(bad.findings.length);
  });

  it("shows how the evidence is decided", () => {
    render(<ReportView report={bad} />);
    const card = screen
      .getByRole("heading", { name: /'internal-isolated' is violated/ })
      .closest("article");
    if (!card) throw new Error("no card");
    const rows = within(card)
      .getAllByRole("listitem")
      .map((r) => r.textContent);
    expect(rows).toEqual([
      "1allow-dmz-tcpno match",
      "2block-dmz-sshno match",
      "3allow-vpnallow",
      "5 later rules are not looked at",
    ]);
  });

  it("leads from a finding to the rule", async () => {
    const onRule = vi.fn();
    render(<ReportView report={bad} onRule={onRule} />);
    const [button] = screen.getAllByRole("button", { name: "Show rule deny-vpn in the editor" });
    if (button) await userEvent.click(button);
    expect(onRule).toHaveBeenCalledWith("deny-vpn");
  });

  it("does not present the absence of findings as a guarantee", () => {
    render(<ReportView report={good} />);
    expect(
      screen.getByText(/It says nothing about how your firewall was configured/),
    ).toBeVisible();
  });

  it("switches tabs with the arrow keys", async () => {
    render(<ReportView report={good} />);
    await userEvent.click(screen.getByRole("tab", { name: /Findings/ }));
    await userEvent.keyboard("{ArrowRight}");
    expect(screen.getByRole("tab", { name: /Invariants and queries/ })).toHaveFocus();
    expect(screen.getByText("Some of this traffic is allowed and some is denied.")).toBeVisible();
    await userEvent.keyboard("{ArrowRight}");
    expect(screen.getAllByRole("row")).toHaveLength(good.rules.length + 2);
  });

  it("warns when checks have no answer", () => {
    render(<ReportView report={{ ...good, complete: false, inconclusive: ["invariant 'x'"] }} />);
    expect(screen.getByRole("status")).toHaveTextContent("This analysis is incomplete.");
    expect(screen.getByText("invariant 'x'")).toBeInTheDocument();
    expect(screen.queryByText("Nothing found")).not.toBeInTheDocument();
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
