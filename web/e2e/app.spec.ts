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
  await page.getByRole("link", { name: "Try the example" }).click();
  await analyze(page);
  await expect(page.getByRole("tab", { name: "Findings 9" })).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "Invariant 'no-public-ssh' is violated" }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Show rule deny-vpn in the editor" }).first().click();
  await expect(editor(page)).toBeFocused();
  const selected = await editor(page).evaluate((node) => {
    const root = node.getRootNode() as ShadowRoot & { getSelection?: () => Selection | null };
    return (root.getSelection?.() ?? getSelection())?.toString();
  });
  expect(JSON.parse(selected ?? "")).toMatchObject({ id: "deny-vpn" });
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
  await expect(
    page.getByRole("heading", { name: "The policy declares no invariants" }),
  ).toBeVisible();
});

test("downloads the report", async ({ page }) => {
  await page.goto("/analyze?sample=three-tier");
  await analyze(page);
  await expect(page.getByRole("heading", { name: "Nothing found" })).toBeVisible();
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
  await expect(other.getByRole("tab", { name: "Findings 9" })).toBeVisible();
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
  await page.getByRole("tab", { name: /Rules/ }).click();
  await expect(page.getByRole("tabpanel").getByText(html)).toBeVisible();
  await expect(page).toHaveTitle("Analyze a policy · ConfigGuard");
});

test("works with the keyboard alone", async ({ page }) => {
  await page.goto("/analyze?sample=three-tier");
  await editor(page).focus();
  await page.keyboard.press("Tab");
  await expect(page.getByRole("button", { name: "Analyze policy" })).toBeFocused();
  await page.keyboard.press("Enter");
  await page.getByRole("tab", { name: /Findings/ }).focus();
  await page.keyboard.press("ArrowRight");
  await expect(page.getByRole("tab", { name: /Invariants and queries/ })).toBeFocused();
  await expect(page.getByText("holds", { exact: true })).toHaveCount(2);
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
    await page.emulateMedia({ colorScheme: scheme, reducedMotion: "reduce" });
    for (const path of ["/", "/docs", "/privacy", "/report", "/nothing"]) {
      await page.goto(path);
      await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
      await noViolations(page);
      await noHorizontalScroll(page);
    }
    await page.goto("/analyze?sample=misconfigured");
    await analyze(page);
    for (const tab of [/Findings/, /Invariants and queries/, /Rules/]) {
      await page.getByRole("tab", { name: tab }).click();
      await noViolations(page);
      await noHorizontalScroll(page);
    }
  });
}
