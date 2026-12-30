/**
 * Checks a running server against `api/openapi.yaml`.
 *
 * CONFIGGUARD_URL is the explicitly selected test server. Set CONFIGGUARD_STORAGE=true when
 * it saves reports; otherwise the tests expect that saving is refused.
 */
import { readFileSync } from "node:fs";
import { connect } from "node:net";
import { Ajv2020 } from "ajv/dist/2020.js";
import addFormats from "ajv-formats";
import { describe, expect, it } from "vitest";
import { parse } from "yaml";

const target = process.env.CONFIGGUARD_URL;
if (!target) throw new Error("Set CONFIGGUARD_URL to an isolated API test instance.");
const base = `${target}/api/v1`;
const storage = process.env.CONFIGGUARD_STORAGE === "true";
const root = new URL("../../", import.meta.url);
const read = (path: string) => readFileSync(new URL(path, root), "utf8");

const contract = parse(read("api/openapi.yaml"));
const ajv = new Ajv2020({ strict: false, allErrors: true });
addFormats.default(ajv);
ajv.addSchema(contract, "contract");

function matches(schema: string, value: unknown) {
  const validate = ajv.getSchema(`contract#/components/schemas/${schema}`);
  if (!validate) throw new Error(`The contract has no schema ${schema}.`);
  validate(value);
  expect(validate.errors ?? []).toEqual([]);
}

const post = (path: string, body: string, headers: Record<string, string> = {}) =>
  fetch(base + path, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body,
  });

async function expectError(response: Response, status: number, code: string) {
  expect(response.status).toBe(status);
  const body = (await response.json()) as { error: { code: string; requestId: string } };
  matches("Error", body);
  expect(body.error.code).toBe(code);
  expect(response.headers.get("x-request-id")).toBe(body.error.requestId);
  return body.error;
}

const samples = ["three-tier", "misconfigured", "dual-stack"];

describe("the contract", () => {
  it("accepts the sample policies", () => {
    for (const name of samples)
      matches("Policy", JSON.parse(read(`fixtures/policies/${name}.json`)));
  });

  it("describes health and version", async () => {
    matches("Health", await (await fetch(`${base}/health`)).json());
    const version = await (await fetch(`${base}/version`)).json();
    matches("Version", version);
    expect(version.storage.enabled).toBe(storage);
  });

  it("answers HEAD without a body", async () => {
    const response = await fetch(`${base}/health`, { method: "HEAD" });
    expect(response.status).toBe(200);
    expect(await response.text()).toBe("");
  });
});

describe("analysis", () => {
  it.each(samples)("reports what the engine reports for %s", async (name) => {
    const response = await post("/analyses", read(`fixtures/policies/${name}.json`));
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(response.headers.get("access-control-allow-origin")).toBeNull();
    const body = await response.json();
    matches("Analysis", body);
    expect(body.id).toBeNull();
    const { work: _, ...report } = body.report;
    expect(report).toEqual(JSON.parse(read(`fixtures/expected/${name}.json`)));
  });

  it("validates without analyzing", async () => {
    const good = await (
      await post("/policies/validate", read("fixtures/policies/three-tier.json"))
    ).json();
    matches("Validation", good);
    expect(good.valid).toBe(true);
    const bad = await (await post("/policies/validate", '{"schemaVersion": 1}')).json();
    matches("Validation", bad);
    expect(bad).toMatchObject({ valid: false, policy: null });
  });
});

describe("iptables import", () => {
  const send = (request: object) => post("/imports/iptables", JSON.stringify(request));

  it("imports what the engine imports, and the result can be analyzed", async () => {
    const text = read("fixtures/iptables/docker.rules");
    const response = await send({
      text,
      chain: "FORWARD",
      inInterface: "docker0",
      outInterface: "br-7f3a",
    });
    expect(response.status).toBe(200);
    const imported = await response.json();
    matches("ImportedPolicy", imported);
    expect(imported).toEqual(JSON.parse(read("fixtures/iptables/expected/docker-between.json")));
    const analysis = await (await post("/analyses", JSON.stringify(imported.policy))).json();
    matches("Analysis", analysis);
    expect(analysis.report.policyDescription).toBe(imported.policy.description);
  });

  it("reads the rules of the chosen address family", async () => {
    const text = read("fixtures/iptables/server.rules") + read("fixtures/iptables/server6.rules");
    const first = await (await send({ text })).json();
    matches("ImportedPolicy", first);
    expect(first).toMatchObject({ family: "ipv4", families: ["ipv4", "ipv6"] });
    const second = await (await send({ text, family: "ipv6" })).json();
    matches("ImportedPolicy", second);
    const alone = JSON.parse(read("fixtures/iptables/expected/server6.json"));
    expect(second.policy.rules).toEqual(alone.policy.rules);
    const versions = JSON.stringify({ before: first.policy, after: second.policy });
    const error = await expectError(await post("/comparisons", versions), 422, "invalid_policy");
    expect(error).toMatchObject({
      issues: [{ code: "different_families", path: "/after/families" }],
    });
    const wrong = await expectError(await send({ text, family: "ipx" }), 422, "invalid_request");
    expect(wrong).toMatchObject({ issues: [{ path: "/family" }] });
  });

  it("explains why rules cannot be imported", async () => {
    const text = "*filter\n:INPUT DROP [0:0]\n-A INPUT -s example.com -j ACCEPT\nCOMMIT\n";
    const rules = await expectError(await send({ text }), 422, "invalid_rules");
    expect(rules).toMatchObject({ issues: [{ code: "invalid_rule", line: 3 }] });
    await expectError(await send({ text: "", chain: 1 }), 422, "invalid_request");
    await expectError(await send({}), 422, "invalid_request");
    await expectError(await post("/imports/iptables", "*filter"), 400, "malformed_document");
    await expectError(await send({ text: "#".repeat(262_145) }), 413, "document_too_large");
  });
});

describe("nftables import", () => {
  const send = (request: object) => post("/imports/nftables", JSON.stringify(request));

  it("imports what the engine imports, and the result can be analyzed", async () => {
    const response = await send({ text: read("fixtures/nftables/docker.nft") });
    expect(response.status).toBe(200);
    const imported = await response.json();
    matches("ImportedPolicy", imported);
    expect(imported).toEqual(JSON.parse(read("fixtures/nftables/expected/docker.json")));
    const analysis = await (await post("/analyses", JSON.stringify(imported.policy))).json();
    matches("Analysis", analysis);
  });

  it("reads the rules of the chosen address family", async () => {
    const text = read("fixtures/nftables/server.nft");
    const imported = await (await send({ text, family: "ipv6", chain: "input" })).json();
    matches("ImportedPolicy", imported);
    expect(imported).toEqual(JSON.parse(read("fixtures/nftables/expected/server-ipv6.json")));
    expect(imported.skipped).toContainEqual({ line: 18, reason: "family" });
  });

  it("explains why rules cannot be imported", async () => {
    const text =
      "table ip t {\nchain c {\ntype filter hook input priority 0\nip saddr $wan drop\n}\n}\n";
    const rules = await expectError(await send({ text }), 422, "invalid_rules");
    expect(rules).toMatchObject({ issues: [{ code: "invalid_rule", line: 4 }] });
    await expectError(await send({ text: "*filter\n" }), 422, "invalid_rules");
    await expectError(await send({}), 422, "invalid_request");
    await expectError(await send({ text: "#".repeat(262_145) }), 413, "document_too_large");
  });
});

describe("AWS security group import", () => {
  const send = (request: object) => post("/imports/aws-security-groups", JSON.stringify(request));
  const text = read("fixtures/aws/security-groups.json");

  it("imports what the engine imports, and the result can be analyzed", async () => {
    const expected = JSON.parse(read("fixtures/aws/expected/web-admin.json"));
    const response = await send({ text, groups: expected.groups });
    expect(response.status).toBe(200);
    const imported = await response.json();
    matches("ImportedPolicy", imported);
    expect(imported).toEqual(expected);
    const analysis = await (await post("/analyses", JSON.stringify(imported.policy))).json();
    matches("Analysis", analysis);
  });

  it("chooses a group and reads the other direction", async () => {
    const first = await (await send({ text })).json();
    expect(first).toEqual(JSON.parse(read("fixtures/aws/expected/web.json")));
    const outbound = JSON.parse(read("fixtures/aws/expected/database-out.json"));
    const request = { text, chain: "outbound", groups: outbound.groups };
    expect(await (await send(request)).json()).toEqual(outbound);
  });

  it("explains why groups cannot be imported", async () => {
    const wrong = await expectError(
      await send({ text: text.replace("203.0.113.0/24", "office") }),
      422,
      "invalid_rules",
    );
    expect(wrong).toMatchObject({ issues: [{ code: "invalid_rule", line: 70 }] });
    const missing = await expectError(await send({ text, groups: ["sg-1"] }), 422, "invalid_rules");
    expect(missing).toMatchObject({ issues: [{ code: "unknown_group" }] });
    await expectError(await send({ text: "{" }), 422, "invalid_rules");
    for (const groups of ["sg-1", [1], null, {}]) {
      const error = await expectError(await send({ text, groups }), 422, "invalid_request");
      expect(error).toMatchObject({ issues: [{ code: "wrong_type", path: "/groups" }] });
    }
  });
});

describe("comparison", () => {
  const before = read("fixtures/policies/three-tier.json");
  const versions = (after: string) => `{"before": ${before}, "after": ${after}}`;

  it.each(["three-tier", "reordered"])("reports what the engine reports for %s", async (name) => {
    const file = name === "reordered" ? "three-tier-reordered" : "three-tier-next";
    const request = versions(read(`fixtures/comparisons/${file}.json`));
    matches("Versions", JSON.parse(request));
    const response = await post("/comparisons", request);
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");
    const { work, ...comparison } = await response.json();
    matches("Comparison", { ...comparison, work });
    expect(comparison).toEqual(JSON.parse(read(`fixtures/comparisons/expected/${name}.json`)));
  });

  it("accepts two large documents and rejects more", async () => {
    const padded = before + " ".repeat(262_144 - before.length);
    const bytes = 524_288 - '{"before": , "after": }'.length;
    const other = before + " ".repeat(bytes - padded.length - before.length);
    const largest = `{"before": ${padded}, "after": ${other}}`;
    expect(largest.length).toBe(524_288);
    const response = await post("/comparisons", largest);
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({ complete: true, changes: [] });
    await expectError(await post("/comparisons", `${largest} `), 413, "document_too_large");
  });

  it("says which version is wrong", async () => {
    const wrong = await expectError(
      await post("/comparisons", versions('{"schemaVersion": 1}')),
      422,
      "invalid_policy",
    );
    expect(wrong).toMatchObject({ issues: [{ path: "/after" }, { path: "/after" }, {}] });
    await expectError(await post("/comparisons", before), 422, "invalid_policy");
    await expectError(await post("/comparisons", versions("")), 400, "malformed_document");
  });
});

describe("errors", () => {
  it("rejects malformed and invalid documents", async () => {
    const malformed = await expectError(
      await post("/analyses", '{\n  "a": 01}'),
      400,
      "malformed_document",
    );
    expect(malformed).toMatchObject({ issues: [{ kind: "syntax", line: 2, column: 8 }] });
    await expectError(await post("/analyses", '{"a": 1, "a": 2}'), 400, "malformed_document");
    await expectError(await post("/analyses", "[".repeat(100_000)), 400, "malformed_document");
    await expectError(await post("/analyses", ""), 400, "malformed_document");
    await expectError(await post("/analyses", "{}"), 422, "invalid_policy");
  });

  it("rejects large documents, with and without a declared length", async () => {
    const large = " ".repeat(262_145);
    await expectError(await post("/analyses", large), 413, "document_too_large");
    const chunked = new Blob([large]).stream();
    const init = {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: chunked,
      duplex: "half",
    };
    await expectError(
      await fetch(`${base}/analyses`, init as RequestInit),
      413,
      "document_too_large",
    );
  });

  it("requires the JSON media type, which keeps other origins out", async () => {
    for (const type of ["text/plain", "application/x-www-form-urlencoded", "application/jsonp"]) {
      const response = await post("/analyses", "{}", { "Content-Type": type });
      await expectError(response, 415, "unsupported_media_type");
    }
    const ok = await post("/policies/validate", "{}", {
      "Content-Type": "Application/JSON; charset=utf-8",
    });
    expect(ok.status).toBe(200);
  });

  it("answers unknown addresses, methods and parameters", async () => {
    await expectError(await fetch(`${base}/nothing`), 404, "not_found");
    for (const id of ["x", "../health", "%27%20OR%201%3D1", "A".repeat(32), "0".repeat(33)]) {
      await expectError(
        await fetch(`${base}/analyses/${encodeURIComponent(id)}`),
        404,
        "not_found",
      );
    }
    const put = await fetch(`${base}/analyses`, { method: "PUT" });
    expect(put.headers.get("allow")).toBe("POST");
    await expectError(put, 405, "method_not_allowed");
    await expectError(await post("/analyses?sotre=true", "{}"), 400, "invalid_parameter");
  });
});

describe.runIf(storage)("saved reports", () => {
  const policy = read("fixtures/policies/misconfigured.json");

  it("can be read until they are deleted", async () => {
    const created = await post("/analyses?store=true", policy);
    expect(created.status).toBe(201);
    const analysis = await created.json();
    matches("Analysis", analysis);
    expect(created.headers.get("location")).toBe(`/api/v1/analyses/${analysis.id}`);
    expect(Date.parse(analysis.expiresAt)).toBeGreaterThan(Date.now());

    const url = `${base}/analyses/${analysis.id}`;
    expect(await (await fetch(url)).json()).toEqual(analysis);
    const findings = await (await fetch(`${url}/findings`)).json();
    matches("Findings", findings);
    expect(findings).toEqual({ id: analysis.id, findings: analysis.report.findings });

    expect((await fetch(url, { method: "DELETE" })).status).toBe(204);
    await expectError(await fetch(url), 404, "analysis_not_found");
    await expectError(await fetch(`${url}/findings`), 404, "analysis_not_found");
    await expectError(await fetch(url, { method: "DELETE" }), 404, "analysis_not_found");
  });

  it("reads and deletes reports using a secret header", async () => {
    const created = await post("/analyses?store=true", policy);
    expect(created.status).toBe(201);
    const analysis = await created.json();
    const url = `${base}/reports`;
    const headers = { "X-Report-Id": analysis.id };
    try {
      await expectError(await fetch(url), 404, "analysis_not_found");
      await expectError(
        await fetch(url, { headers: { "X-Report-Id": "invalid" } }),
        404,
        "analysis_not_found",
      );
      expect(await (await fetch(url, { headers })).json()).toEqual(analysis);
      expect(await (await fetch(`${url}/findings`, { headers })).json()).toEqual({
        id: analysis.id,
        findings: analysis.report.findings,
      });
      expect((await fetch(url, { headers, method: "DELETE" })).status).toBe(204);
      await expectError(await fetch(url, { headers }), 404, "analysis_not_found");
    } finally {
      await fetch(url, { headers, method: "DELETE" });
    }
  });

  it("have unpredictable identifiers", async () => {
    const ids = await Promise.all(
      Array.from(
        { length: 5 },
        async () => (await (await post("/analyses?store=true", policy)).json()).id,
      ),
    );
    expect(new Set(ids).size).toBe(5);
    await Promise.all(ids.map((id) => fetch(`${base}/analyses/${id}`, { method: "DELETE" })));
  });

  it("keep hostile text intact", async () => {
    const name = `'); DROP TABLE analyses; -- "<script>` + "\\ \t é 😀";
    const document = JSON.stringify({ schemaVersion: 1, name, defaultAction: "deny", rules: [] });
    const { id } = await (await post("/analyses?store=true", document)).json();
    const saved = await (await fetch(`${base}/analyses/${id}`)).json();
    expect(saved.report.policyName).toBe(name);
    await fetch(`${base}/analyses/${id}`, { method: "DELETE" });
  });
});

describe.runIf(!storage)("without storage", () => {
  it("refuses to save instead of pretending", async () => {
    const policy = read("fixtures/policies/three-tier.json");
    await expectError(await post("/analyses?store=true", policy), 409, "storage_disabled");
    await expectError(await fetch(`${base}/analyses/${"0".repeat(32)}`), 409, "storage_disabled");
  });
});

/** Sends raw bytes and returns the start of the answer, or an empty string if there is none. */
function send(bytes: string) {
  const { hostname, port } = new URL(base);
  return new Promise<string>((resolve) => {
    const socket = connect(Number(port), hostname, () => socket.write(bytes, "latin1"));
    let answer = "";
    socket.on("data", (chunk) => {
      answer += chunk.toString("latin1");
      socket.destroy();
    });
    socket.on("error", () => {});
    socket.on("close", () => resolve(answer.split("\r\n")[0] ?? ""));
  });
}

// These take several seconds each and do not depend on each other.
describe.concurrent("under attack", () => {
  const head = "POST /api/v1/analyses HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\n";

  it("rejects ambiguous and malformed requests", async ({ expect }) => {
    const both = `${head}Content-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n`;
    expect(await send(both)).toMatch(/ 400 /);
    expect(await send("\x16\x03\x01\x02".repeat(30))).toMatch(/ 400 |^$/);
    expect(await send("GET /api/v1/health HTTP/1.1\r\n\r\n")).toMatch(/ 400 /);
  });

  it("does not wait for stalled clients", async ({ expect }) => {
    const start = Date.now();
    const answers = await Promise.all([
      send("GET /api/v1/health HTT"),
      send(`${head}Content-Length: 100\r\n\r\n{`),
    ]);
    expect(answers[0]).not.toMatch(/ 200 /);
    expect(answers[1]).toMatch(/ 408 /);
    expect(Date.now() - start).toBeLessThan(15_000);
    // Interrupted requests are the client's fault and must not look like failures of the server.
    const metrics = await (await fetch(new URL("/metrics", base))).text();
    expect(metrics).toContain('route="/api/v1/analyses",status="400"');
    expect(metrics).not.toContain('status="500"');
  });

  it("limits running analyses and keeps answering other requests", async ({ expect }) => {
    // Boxes that are shifted in every dimension fragment each other and use up the work limit.
    const ip = (n: number) => [24, 16, 8, 0].map((shift) => (n >>> shift) & 255).join(".");
    const rules = Array.from({ length: 1000 }, (_, i) => ({
      id: `r${i}`,
      action: i % 2 ? "allow" : "deny",
      protocol: "tcp",
      source: `${ip(i * 1000)}-${ip(i * 1000 + 700_000)}`,
      destination: `${ip(i * 7000)}-${ip(i * 7000 + 900_000)}`,
      sourcePorts: `${i * 7}-${i * 7 + 30_000}`,
      destinationPorts: `${i * 7}-${i * 7 + 30_000}`,
    }));
    const any = { protocol: "any", source: "any", destination: "any" };
    const invariants = [{ id: "x", ...any, expect: "deny" }];
    const worst = JSON.stringify({
      schemaVersion: 1,
      name: "w",
      defaultAction: "deny",
      rules,
      invariants,
    });

    const analyses = Promise.all(
      Array.from({ length: 12 }, async () => {
        const response = await post("/analyses", worst);
        const body = await response.json();
        return { status: response.status, complete: body.report?.complete, code: body.error?.code };
      }),
    );
    let done = false;
    analyses.finally(() => {
      done = true;
    });
    let slowest = 0;
    while (!done) {
      const start = Date.now();
      expect((await fetch(`${base}/health`)).status).toBe(200);
      slowest = Math.max(slowest, Date.now() - start);
      await new Promise((resolve) => setTimeout(resolve, 200));
    }
    const results = await analyses;
    const finished = results.filter((r) => r.status === 200);
    const refused = results.filter((r) => r.status === 503);
    expect(finished.length).toBeGreaterThan(0);
    expect(finished.every((r) => r.complete === false)).toBe(true);
    expect(refused.length).toBeGreaterThan(0);
    expect(refused.every((r) => r.code === "busy")).toBe(true);
    expect(finished.length + refused.length).toBe(results.length);
    expect(slowest).toBeLessThan(1500);
  });
});

describe("workbench", () => {
  it.each([
    ["ufw", "ufw/status.txt", 2],
    ["firewalld", "firewalld/public.txt", 4],
    ["azure-nsg", "azure/nsg.json", 5],
  ] as const)("imports %s and analyzes the canonical policy", async (format, file, count) => {
    const response = await post(
      `/imports/${format}`,
      JSON.stringify({ text: read(`fixtures/${file}`) }),
    );
    expect(response.status).toBe(200);
    const imported = await response.json();
    matches("ImportedPolicy", imported);
    expect(imported.format).toBe(format);
    expect(imported.policy.partial).toBe(true);
    expect(imported.policy.rules).toHaveLength(count);
    const analysis = await post("/analyses", JSON.stringify(imported.policy));
    expect(analysis.status).toBe(200);
    matches("Analysis", await analysis.json());
  });

  it("runs a suite, fails unexpected decisions and rejects unknown queries", async () => {
    const suite = JSON.parse(read("fixtures/suites/vps.json"));
    matches("TestSuite", suite);
    const good = await post("/suites", JSON.stringify(suite));
    expect(good.status).toBe(200);
    const result = await good.json();
    matches("SuiteResult", result);
    expect(result).toMatchObject({ passed: true, complete: true, comparison: null });
    suite.checks[0].expect = "allowed";
    const failed = await post("/suites", JSON.stringify(suite));
    expect(failed.status).toBe(200);
    expect(await failed.json()).toMatchObject({ passed: false, complete: true });
    suite.checks[0].id = "missing";
    await expectError(await post("/suites", JSON.stringify(suite)), 422, "invalid_suite");
  });
});
