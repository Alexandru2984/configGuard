import { defineConfig, devices } from "@playwright/test";

/**
 * Runs against a deployed stack, by default the one of `docker compose up`, because the content
 * security policy and the proxy limits are part of what is tested.
 */
export default defineConfig({
  testDir: "e2e",
  timeout: 30_000,
  fullyParallel: true,
  workers: 4,
  forbidOnly: Boolean(process.env.CI),
  reporter: [["list"]],
  use: {
    baseURL: process.env.CONFIGGUARD_URL ?? "http://127.0.0.1:18890",
    trace: "retain-on-failure",
  },
  projects: [
    { name: "desktop", use: { ...devices["Desktop Chrome"] } },
    { name: "phone", use: { ...devices["Pixel 7"] }, grep: /@phone/ },
  ],
});
