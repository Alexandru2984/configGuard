import { defineConfig, devices } from "@playwright/test";

/**
 * Runs against an explicitly selected test stack, because the content
 * security policy and the proxy limits are part of what is tested.
 */
const target = process.env.CONFIGGUARD_URL;
if (!target) throw new Error("Set CONFIGGUARD_URL to an isolated browser test stack.");

export default defineConfig({
  testDir: "e2e",
  timeout: 30_000,
  fullyParallel: true,
  workers: 4,
  forbidOnly: Boolean(process.env.CI),
  reporter: [["list"]],
  use: {
    baseURL: target,
    trace: "retain-on-failure",
  },
  projects: [
    { name: "desktop", use: { ...devices["Desktop Chrome"] } },
    { name: "phone", use: { ...devices["Pixel 7"] }, grep: /@phone/ },
  ],
});
