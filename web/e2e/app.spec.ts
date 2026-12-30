import { readFile } from "node:fs/promises";
import AxeBuilder from "@axe-core/playwright";
import { expect, type Page, test } from "@playwright/test";
import { randomAddress } from "./address";

/**
 * Any violation of the content security policy and any script error fails the test. Every test has a
 * client address of its own, as set by the reverse proxy of the host, because of the rate limits.
 */
test.beforeEach(async ({ page, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await context.setExtraHTTPHeaders({ "X-Real-IP": randomAddress() });
  page.on("pageerror", (error) => {
    throw error;
  });
  page.on("console", (message) => {
    if (/Content Security Policy|Refused to/.test(message.text())) throw new Error(message.text());
  });
});

const editor = (page: Page) => page.getByRole("textbox", { name: "Policy document" });
const analyze = (page: Page) => page.getByRole("button", { name: "Analyze policy" }).click();

/**
 * Replaces the document by pasting. When text is typed over a selection, Chrome tries to keep the
 * style of the old text with a style attribute. The policy blocks that, without any visible effect,
 * but it would count as a violation here.
 */
async function replaceDocument(page: Page, text: string) {
  await editor(page).click();
  await page.keyboard.press("ControlOrMeta+a");
  await page.evaluate((value) => navigator.clipboard.writeText(value), text);
  await page.keyboard.press("ControlOrMeta+v");
}

async function noViolations(page: Page) {
  const result = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21aa"])
    .analyze();
  expect(
    result.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target).join(" ")}`),
  ).toEqual([]);
}

async function noHorizontalScroll(page: Page) {
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
  expect(overflow).toBeLessThanOrEqual(0);
}

test("analyzes the example and leads to the rule in the editor", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("link", { name: "Open this example" }).click();
  await analyze(page);
  await expect(page.getByText("2 of 2 invariants are violated")).toBeVisible();
  await expect(page.getByText("Invariant 'no-public-ssh' is violated")).toBeVisible();
  await expect(page.getByText("never used", { exact: true }).first()).toBeAttached();
  await page.getByRole("button", { name: "Show rule deny-vpn in the editor" }).first().click();
  await expect(editor(page)).toBeFocused();
  // What is copied is the text of the document, without the notes that the editor shows in it.
  await page.keyboard.press("ControlOrMeta+c");
  const selected = await page.evaluate(() => navigator.clipboard.readText());
  expect(JSON.parse(selected)).toMatchObject({ id: "deny-vpn" });
});

test("analyzes iptables rules, line by line and per interface @phone", async ({ page }) => {
  const rules = await readFile("../fixtures/iptables/docker.rules", "utf8");
  await page.goto("/");
  await page.getByRole("link", { name: "Check your rules" }).click();
  await expect(
    page.getByText(/nft list ruleset or aws ec2 describe-security-groups, or a policy/),
  ).toBeVisible();
  await replaceDocument(page, rules);
  await analyze(page);
  await expect(page.getByText(/from eth0 to docker0/)).toBeVisible();
  await page.getByLabel("New connections in chain").selectOption("INPUT");
  await expect(page.getByText(/New IPv4 connections to this host/)).toBeVisible();
  await expect(page.getByLabel("leaving on")).toHaveCount(0);
  await page.getByLabel("New connections in chain").selectOption("FORWARD");
  await expect(page.getByText("Every rule for this traffic is used")).toBeVisible();
  await page.getByLabel("arriving on").selectOption("docker0");
  await expect(page.getByText(/from docker0 to docker0/)).toBeVisible();
  await page.getByLabel("leaving on").selectOption("br-7f3a");
  await expect(page.getByText("2 of 3 rules are never used for this traffic")).toBeVisible();
  await expect(page.getByText("never used here", { exact: true })).toHaveCount(2);
  await page.getByRole("button", { name: "Show rule FORWARD-5 in the editor" }).first().click();
  await page.keyboard.press("ControlOrMeta+c");
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(
    "-A FORWARD -i docker0 ! -o docker0 -j ACCEPT",
  );
  await noViolations(page);
  await noHorizontalScroll(page);

  // The policy made from the rules can be edited and gives the same result.
  await page.getByRole("button", { name: "Edit as policy" }).click();
  await analyze(page);
  await expect(page.getByText("2 of 3 rules are never used for this traffic")).toBeVisible();
  await expect(page.getByLabel("New connections in chain")).toHaveCount(0);
});

test("analyzes the rules of both address families @phone", async ({ page }) => {
  await page.goto("/analyze?sample=iptables");
  await analyze(page);
  await expect(page.getByText(/New IPv4 connections to this host/)).toBeVisible();
  await page.getByLabel("Rules for").selectOption("IPv6");
  await expect(page.getByText(/New IPv6 connections to this host/)).toBeVisible();
  await noViolations(page);
  await noHorizontalScroll(page);

  await page.getByLabel("Load an example").selectOption("dual-stack");
  await analyze(page);
  await expect(page.getByText(/invariants? (is|are) violated/)).toBeVisible();
  await expect(
    page.getByText(/Example packet: tcp from \[2001:db8:f::1\]:40000/).first(),
  ).toBeAttached();
  await expect(page.getByLabel("Rules for")).toBeHidden();
  await noViolations(page);
  await noHorizontalScroll(page);
});

test("analyzes nftables rules with several chains at a hook @phone", async ({ page }) => {
  await page.goto("/analyze?sample=nftables");
  // Verdicts are the colored words, and the text is not checked as JSON.
  await expect(editor(page).locator(".cm-allow", { hasText: "accept" }).first()).toBeVisible();
  await expect(editor(page).locator(".cm-lintRange-error")).toHaveCount(0);
  await analyze(page);
  await expect(page.getByText(/f2b-chain \(inet f2b-table\), input \(inet filter\)/)).toBeVisible();
  await page.getByRole("button", { name: "Show rule input-7 in the editor" }).first().click();
  await page.keyboard.press("ControlOrMeta+c");
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(
    "\t\tip saddr 192.0.2.66 tcp dport 8080 drop",
  );
  await page.getByLabel("Rules for").selectOption("IPv6");
  await expect(page.getByText(/New IPv6 connections to this host/)).toBeVisible();
  await noViolations(page);
  await noHorizontalScroll(page);

  await replaceDocument(page, await readFile("../fixtures/nftables/docker.nft", "utf8"));
  await analyze(page);
  await expect(page.getByText(/from eth0 to docker0/)).toBeVisible();
  await page.getByLabel("arriving on").selectOption("docker0");
  await page.getByLabel("leaving on").selectOption("eth0");
  await expect(page.getByText(/from docker0 to eth0/)).toBeVisible();
  await noViolations(page);
  await noHorizontalScroll(page);
});

test("analyzes the security groups of an AWS resource @phone", async ({ page }) => {
  await page.goto("/analyze?sample=aws");
  await analyze(page);
  await expect(page.getByText(/inbound rules of the security group web/)).toBeVisible();
  await page.getByRole("button", { name: "Show rule web-4 in the editor" }).first().click();
  await expect(page.getByText("covered by other rules", { exact: true })).toBeVisible();
  await page.getByRole("combobox", { name: "and", exact: true }).selectOption("admin");
  await expect(page.getByText(/security groups web .*, which add up/)).toBeVisible();
  await page.getByRole("button", { name: "Show rule admin-1 in the editor" }).first().click();
  await page.keyboard.press("ControlOrMeta+c");
  expect(await page.evaluate(() => navigator.clipboard.readText())).toContain("198.51.100.7/32");
  await noViolations(page);
  await noHorizontalScroll(page);

  await page.getByRole("button", { name: "Remove group admin" }).click();
  await expect(page.getByText(/inbound rules of the security group web/)).toBeVisible();
  await page.getByRole("combobox", { name: "New connections" }).selectOption("outbound");
  await expect(page.getByText(/outbound rules of the security group web/)).toBeVisible();
  await noViolations(page);
  await noHorizontalScroll(page);
});

test("leads to iptables rules that cannot be read", async ({ page }) => {
  await page.goto("/analyze?sample=none");
  await replaceDocument(
    page,
    "*filter\n:INPUT DROP [0:0]\n-A INPUT -s example.com -j DROP\nCOMMIT",
  );
  await analyze(page);
  await page.getByRole("button", { name: /'example.com' is not an IPv4 address.*line 3/ }).click();
  await expect(editor(page)).toBeFocused();
  await page.keyboard.press("ControlOrMeta+c");
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(
    "-A INPUT -s example.com -j DROP",
  );
});

test("fixes an invalid policy step by step", async ({ page }) => {
  await page.goto("/analyze?sample=blank");
  await replaceDocument(page, '{\n  "schemaVersion": 1,\n  "name": "x"');
  await analyze(page);
  await expect(page.getByRole("alert")).toContainText("cannot be read as JSON");
  const rule = {
    id: "a",
    action: "allow",
    protocol: "tcp",
    source: "10.0.0.1/24",
    destination: "any",
  };
  const policy = { schemaVersion: 1, name: "x", defaultAction: "deny", rules: [rule] };
  await replaceDocument(page, JSON.stringify(policy, null, 2));
  await analyze(page);
  await expect(page.getByRole("alert")).toContainText("Did you mean '10.0.0.0/24'?");
  rule.source = "10.0.0.0/24";
  await replaceDocument(page, JSON.stringify(policy, null, 2));
  await analyze(page);
  await expect(page.getByText("The policy declares no invariants", { exact: true })).toBeVisible();
});

test("downloads the report", async ({ page }) => {
  await page.goto("/analyze?sample=three-tier");
  await analyze(page);
  await expect(page.getByText("Every rule is used")).toBeVisible();
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("button", { name: "Download report" }).click(),
  ]);
  expect(download.suggestedFilename()).toBe("configguard-three-tier-web-application.json");
  const report = JSON.parse(await readFile(await download.path(), "utf8"));
  expect(report).toMatchObject({ complete: true, findings: [] });
});

test("saves, shares and deletes a report", async ({ page, context }) => {
  await page.goto("/analyze?sample=misconfigured");
  await page.getByRole("checkbox", { name: /Save the report/ }).check();
  await analyze(page);
  const link = page.getByRole("link", { name: "Open saved report" });
  const href = (await link.getAttribute("href")) ?? "";
  expect(href).toMatch(/^\/report#[0-9a-f]{32}$/);

  const other = await context.newPage();
  await other.goto(href);
  await expect(other.getByRole("heading", { name: "Misconfigured edge firewall" })).toBeVisible();
  await expect(other.getByRole("heading", { name: "Rules and 9 findings" })).toBeVisible();
  await other.getByRole("button", { name: "Delete report" }).click();
  await other.getByRole("button", { name: "Delete now" }).click();
  await expect(other.getByRole("status")).toHaveText("The report was deleted.");
  await other.reload();
  await expect(other.getByRole("status")).toContainText(
    "does not exist, has expired or was deleted",
  );
});

test("shows hostile text as text", async ({ page }) => {
  await page.goto("/analyze?sample=blank");
  const html = '<img src=x onerror="document.title=1"><script>document.title=2</script>';
  await replaceDocument(
    page,
    JSON.stringify({
      schemaVersion: 1,
      name: html,
      defaultAction: "allow",
      rules: [
        {
          id: "r",
          description: html,
          action: "deny",
          protocol: "any",
          source: "any",
          destination: "any",
        },
      ],
    }),
  );
  await analyze(page);
  const rules = page.getByRole("list", { name: "Rules in evaluation order" });
  await expect(rules.getByText(html)).toBeVisible();
  await expect(page).toHaveTitle("Analyze firewall rules | ConfigGuard");
});

test("compares two versions and leads to the rules of each", async ({ page }) => {
  await page.goto("/compare");
  await page.getByRole("button", { name: "Compare versions" }).click();
  await expect(page.getByText("1 newly allowed, 1 newly denied")).toBeVisible();
  const selected = async () => {
    await page.keyboard.press("ControlOrMeta+c");
    return page.evaluate(() => navigator.clipboard.readText());
  };
  await page.getByRole("button", { name: "Show rule INPUT-9 in the new version" }).click();
  await expect(page.getByRole("textbox", { name: "New version" })).toBeFocused();
  expect(await selected()).toBe("-A INPUT -p udp -m udp --dport 51820 -j ACCEPT");
  await page.getByRole("button", { name: "Show rule INPUT-11 in the current version" }).click();
  await expect(page.getByRole("textbox", { name: "Current version" })).toBeFocused();
  expect(await selected()).toBe("-A INPUT -j REJECT --reject-with icmp-port-unreachable");

  await page.getByLabel("New connections in chain").selectOption("FORWARD");
  await expect(page.getByText("Both versions decide every IPv4 packet alike")).toBeVisible();

  await page.getByLabel("Load an example").selectOption("reordered");
  await expect(page.getByText("Both versions decide every IPv4 packet alike")).toBeHidden();
  await page.getByRole("button", { name: "Compare versions" }).click();
  await expect(page.getByText("Both versions decide every IPv4 packet alike")).toBeVisible();
  await expect(page.getByLabel("New connections in chain")).toBeHidden();
});

test("shows a problem in the version that has it", async ({ page }) => {
  await page.goto("/compare?sample=three-tier");
  await page.getByLabel("Current version file").setInputFiles({
    name: "current.json",
    mimeType: "application/json",
    buffer: Buffer.from('{"schemaVersion": 1, "name": "x", "defaultAction": "maybe", "rules": []}'),
  });
  await page.getByRole("button", { name: "Compare versions" }).click();
  await page.getByRole("button", { name: /defaultAction/ }).click();
  await expect(page.getByRole("textbox", { name: "Current version" })).toBeFocused();
});

test("works with the keyboard alone", async ({ page }) => {
  await page.goto("/analyze?sample=three-tier");
  await editor(page).focus();
  await page.keyboard.press("Tab");
  await expect(page.getByRole("button", { name: "Analyze policy" })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.getByText("All 2 invariants hold")).toBeVisible();
  const [first] = await page.locator("details.finding > summary").all();
  if (!first) throw new Error("no invariants");
  await first.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByText(/This traffic must be denied/)).toBeVisible();
});

test("remembers the theme", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "light" });
  await page.goto("/");
  await page.getByRole("button", { name: "Use the dark theme" }).click();
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
});

for (const scheme of ["light", "dark"] as const) {
  test(`is accessible and fits the screen, ${scheme} @phone`, async ({ page }) => {
    test.setTimeout(60_000);
    await page.emulateMedia({ colorScheme: scheme, reducedMotion: "reduce" });
    for (const path of ["/", "/docs", "/privacy", "/report", "/nothing"]) {
      await page.goto(path);
      await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
      await noViolations(page);
      await noHorizontalScroll(page);
    }
    await page.goto("/compare");
    await page.getByRole("button", { name: "Compare versions" }).click();
    await expect(page.getByText("1 newly allowed, 1 newly denied")).toBeVisible();
    await noViolations(page);
    await noHorizontalScroll(page);
    await page.goto("/analyze?sample=misconfigured");
    await analyze(page);
    for (const grouping of ["Rule", "Category"]) {
      await page.getByRole("radio", { name: grouping }).check();
      await page.locator("details").evaluateAll((all) => {
        for (const details of all as HTMLDetailsElement[]) details.open = true;
      });
      await noViolations(page);
      await noHorizontalScroll(page);
    }
  });
}

test("explores traffic, appends a check and verifies cleanup @phone", async ({ page }) => {
  test.setTimeout(45_000);
  await page.goto("/analyze?sample=misconfigured");
  await analyze(page);
  await expect(page.getByText("2 of 2 invariants are violated")).toBeVisible();
  await page.getByText("Traffic lab", { exact: true }).click();
  await page.getByRole("combobox", { name: "Protocol", exact: true }).selectOption("udp");
  await page.getByLabel("Destination address, CIDR or zone:NAME").fill("10.2.0.5");
  await page.getByLabel("Destination port or range").fill("51820");
  await page.getByRole("button", { name: "Check traffic" }).click();
  await expect(page.getByText("Result: allowed")).toBeVisible();
  await page.getByText("Verified rule cleanup", { exact: true }).click();
  await page.getByRole("button", { name: "Verify cleanup" }).click();
  await expect(page.getByText("Complete comparison: no packet decision changes.")).toBeVisible();
  await page.getByRole("combobox", { name: "Severity", exact: true }).selectOption("critical");
  await expect(page.getByText(/Showing 1 of 9 findings/)).toBeVisible();
  await noViolations(page);
  await noHorizontalScroll(page);
  await page.getByRole("button", { name: "Add check to policy" }).click();
  await analyze(page);
  await expect(page.getByText("traffic-check-1", { exact: true })).toBeVisible();
});

test("uses the visual studio, topology, local versions and regression suite @phone", async ({
  page,
}) => {
  await page.goto("/studio");
  await page.getByLabel("Load policy template").selectOption("vps");
  await page.getByRole("button", { name: "Validate policy" }).click();
  await expect(page.getByText("Policy validated by Lean.")).toBeVisible();
  await page.getByRole("button", { name: "Network topology" }).click();
  await page.getByRole("button", { name: "Explore traffic" }).click();
  await expect(page.getByRole("table")).toBeVisible();
  await noHorizontalScroll(page);
  await page.getByRole("button", { name: "Version history" }).click();
  await page.getByLabel("Version label").fill("Baseline");
  await page.getByRole("button", { name: "Save local version" }).click();
  await expect(page.getByText("Baseline", { exact: true }).first()).toBeVisible();
  await page.getByRole("button", { name: "Policy editor" }).click();
  await page.getByRole("button", { name: "Move down" }).click();
  await expect(page.getByRole("list", { name: "Rules" }).getByRole("button").first()).toContainText(
    "admin-ssh",
  );
  await page.getByRole("button", { name: "Version history" }).click();
  await page
    .getByRole("combobox", { name: "Baseline", exact: true })
    .selectOption({ label: "Baseline" });
  await page.getByRole("button", { name: "Compare versions" }).click();
  await expect(page.getByText("Rule document changes")).toBeVisible();
  await expect(page.getByText(/public-web \(was 1; now 2\)/)).toBeVisible();
  await expect(page.getByText(/Both versions decide every/)).toBeVisible();
  await page.getByRole("button", { name: "Test suite" }).click();
  await page.getByLabel("inspect-no-external-ssh").selectOption("denied");
  await page.getByLabel("Comparison baseline").selectOption({ label: "Baseline" });
  await page.getByRole("button", { name: "Run suite" }).click();
  await expect(page.getByText("Suite passed", { exact: true })).toBeVisible();
  await noViolations(page);
  await noHorizontalScroll(page);
  await page.getByLabel("inspect-no-external-ssh").selectOption("allowed");
  await page.getByRole("button", { name: "Run suite" }).click();
  await expect(page.getByText("Suite failed", { exact: true })).toBeVisible();
  await page.reload();
  await page.getByRole("button", { name: "Version history" }).click();
  await expect(page.getByText("Baseline", { exact: true }).first()).toBeVisible();
  await page.getByRole("button", { name: "Delete", exact: true }).click();
  await expect(page.getByText("No saved versions in this browser.")).toBeVisible();
});
