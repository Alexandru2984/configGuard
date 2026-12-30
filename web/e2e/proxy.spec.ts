import { request as httpRequest } from "node:http";
import { expect, test } from "@playwright/test";
import { randomAddress } from "./address";

const policy = { schemaVersion: 1, name: "x", defaultAction: "deny", rules: [] };

/** Sends the path exactly as written, which other clients would normalize. */
function raw(base: string, path: string) {
  return new Promise<{ status: number; body: string }>((resolve, reject) => {
    const { hostname, port } = new URL(base);
    const request = httpRequest({ hostname, port, path }, (response) => {
      let body = "";
      response.setEncoding("utf8");
      response.on("data", (chunk) => {
        body += chunk;
      });
      response.on("end", () => resolve({ status: response.statusCode ?? 0, body }));
    });
    request.on("error", reject);
    request.end();
  });
}

test("sends security headers", async ({ request }) => {
  for (const path of ["/", "/theme.js", "/docs"]) {
    const headers = (await request.get(path)).headers();
    expect(headers["content-security-policy"]).toContain("default-src 'none'");
    expect(headers["content-security-policy"]).not.toContain("unsafe");
    expect(headers["x-content-type-options"]).toBe("nosniff");
    expect(headers["referrer-policy"]).toBe("no-referrer");
    expect(headers["cache-control"]).toContain("no-transform");
    expect(headers.server).not.toMatch(/\d/);
  }
  const api = (await request.get("/api/v1/health")).headers();
  expect(api["cache-control"]).toBe("no-store");
  expect(api["x-content-type-options"]).toBe("nosniff");
});

test("does not lead to internal addresses", async ({ baseURL }) => {
  const paths = [
    "/metrics",
    "/api/metrics",
    "/api/v1/../../metrics",
    "/api/v1/..%2f..%2fmetrics",
    "/metrics/../api/v1/health",
    "/metrics/..%2fapi/v1/health",
    "/metrics%3f/../api/v1/health",
    "//metrics",
  ];
  for (const path of paths) {
    const { body } = await raw(baseURL ?? "", path);
    expect(body, path).not.toContain("configguard_");
  }
});

const rules = { text: "*filter\n:INPUT DROP [0:0]\nCOMMIT\n" };
const tables = {
  text: "table ip t { chain c { type filter hook input priority 0; policy drop; }; }",
};

const groups = {
  text: '{"SecurityGroups": [{"GroupId": "sg-1", "GroupName": "a", "IpPermissions": []}]}',
};

for (const [path, data, requests] of [
  ["/api/v1/analyses", policy, 16],
  ["/api/v1/policies/validate", policy, 16],
  ["/api/v1/imports/iptables", rules, 21],
  ["/api/v1/imports/nftables", tables, 21],
  ["/api/v1/imports/aws-security-groups", groups, 21],
  ["/api/v1/comparisons", { before: policy, after: policy }, 16],
  [
    "/api/v1/suites",
    { schemaVersion: 1, policy, checks: [], baseline: policy, comparison: "equivalent" },
    16,
  ],
] as const) {
  test(`limits ${path} per client address`, async ({ request }) => {
    const send = (address: string) =>
      request.post(path, { data, headers: { "X-Real-IP": address } });
    const address = randomAddress();
    const responses = await Promise.all(Array.from({ length: requests }, () => send(address)));
    const limited = responses.filter((r) => r.status() === 429);
    expect(limited.length).toBeGreaterThanOrEqual(4);
    expect(await limited[0]?.json()).toMatchObject({ error: { code: "rate_limited" } });
    expect((await send(randomAddress())).status()).toBe(200);
  });
}

test("counts an IPv6 network as one client", async ({ request }) => {
  const group = () => (1 + Math.floor(Math.random() * 0xfffe)).toString(16);
  const network = `2001:db8:${group()}:${group()}`;
  const responses = await Promise.all(
    Array.from({ length: 16 }, () =>
      request.post("/api/v1/analyses", {
        data: policy,
        headers: { "X-Real-IP": `${network}:${group()}:${group()}:${group()}:${group()}` },
      }),
    ),
  );
  expect(responses.filter((r) => r.status() === 429).length).toBeGreaterThanOrEqual(4);
});

test("counts a compressed IPv6 network as one client", async ({ request }) => {
  const network = `2001:db8:${1 + Math.floor(Math.random() * 0xfffe)}:0`;
  const responses = await Promise.all(
    Array.from({ length: 16 }, (_, i) =>
      request.post("/api/v1/analyses", {
        data: policy,
        headers: { "X-Real-IP": `${network}::${i + 1}` },
      }),
    ),
  );
  expect(responses.filter((r) => r.status() === 429).length).toBeGreaterThanOrEqual(4);
});

test("lets two large documents through for a comparison", async ({ request }) => {
  const document = JSON.stringify(policy) + " ".repeat(250_000);
  const response = await request.post("/api/v1/comparisons", {
    data: `{"before": ${document}, "after": ${document}}`,
    headers: { "Content-Type": "application/json", "X-Real-IP": randomAddress() },
  });
  expect(response.status()).toBe(200);
  expect(await response.json()).toMatchObject({ complete: true, changes: [] });
});

test("rejects large bodies in the format of the API", async ({ request }) => {
  const response = await request.post("/api/v1/analyses", {
    data: " ".repeat(400_000),
    headers: { "Content-Type": "application/json", "X-Real-IP": randomAddress() },
  });
  expect(response.status()).toBe(413);
  expect(await response.json()).toMatchObject({ error: { code: "document_too_large" } });
});

test("serves indexable pages and keeps saved report pages out of search", async ({ request }) => {
  const home = await request.get("/");
  expect(await home.text()).toContain("Understand your firewall before deploying changes");
  const docs = await request.get("/docs");
  expect(await docs.text()).toContain('rel="canonical" href="https://config.micutu.com/docs"');
  const report = await request.get("/report");
  expect(await report.text()).toContain('name="robots" content="noindex, nofollow"');
  const sitemap = await (await request.get("/sitemap.xml")).text();
  expect(sitemap).toContain("https://config.micutu.com/analyze");
  expect(sitemap).toContain("https://config.micutu.com/studio");
  expect(sitemap).toContain("https://config.micutu.com/offline");
  expect(sitemap).not.toContain("/report");
  expect((await request.get("/studio")).status()).toBe(200);
  expect((await request.get("/offline")).status()).toBe(200);
  expect((await request.get("/unknown-configguard-page")).status()).toBe(404);
  const redirect = await request.get("/analyze/?sample=blank", { maxRedirects: 0 });
  expect(redirect.status()).toBe(308);
  expect(redirect.headers().location).toBe("/analyze?sample=blank");
});
